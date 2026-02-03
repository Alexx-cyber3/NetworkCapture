import sys
import threading
import time
import pandas as pd
from modules.capture import TrafficCapturer
from modules.features import FeatureExtractor
from modules.filtering import ExtremeFilter
from modules.logger import TrafficLogger
from colorama import Fore, Style

class MaliciousTrafficDetector:
    def __init__(self):
        self.extractor = FeatureExtractor()
        self.filter = ExtremeFilter()
        self.packet_buffer = []
        self.running = False

    def process_packet(self, packet):
        features = self.extractor.extract_features(packet)
        if features:
            self.packet_buffer.append(features)

    def analysis_loop(self):
        TrafficLogger.log_info("Analysis engine started...")
        while self.running:
            if len(self.packet_buffer) >= 20:
                # Extract batch and clear buffer
                batch = self.packet_buffer[:20]
                self.packet_buffer = self.packet_buffer[20:]
                
                df = pd.DataFrame(batch)
                if not df.empty:
                    anomalies = self.filter.apply_filtering(df)
                    for anomaly in anomalies:
                        TrafficLogger.log_alert(anomaly['type'], anomaly['details'])
            
            time.sleep(0.5)

    def run(self, interface=None):
        print(f"{Fore.GREEN}{Style.BRIGHT}=== REAL-TIME MALICIOUS TRAFFIC DETECTION SYSTEM ===")
        print(f"{Fore.GREEN}Module 1: Scapy (Capture)")
        print(f"{Fore.GREEN}Module 2: Pyshark (Features)")
        print(f"{Fore.GREEN}Module 3: Pandas (Extreme Filtering)")
        print(f"{Fore.GREEN}Module 4: Logging (Alerts)")
        print("=" * 50)

        self.running = True
        
        # Start analysis thread
        analysis_thread = threading.Thread(target=self.analysis_loop, daemon=True)
        analysis_thread.start()

        # Start capture
        capturer = TrafficCapturer(interface=interface, packet_callback=self.process_packet)
        try:
            capturer.start_capture()
        except KeyboardInterrupt:
            TrafficLogger.log_info("Stopping detection system...")
            self.running = False
            sys.exit(0)

if __name__ == "__main__":
    detector = MaliciousTrafficDetector()
    
    # Optional: List interfaces if none provided
    if len(sys.argv) < 2:
        print("Usage: python main.py <interface>")
        print("Available interfaces:")
        interfaces = TrafficCapturer.get_interfaces()
        for idx, iface in enumerate(interfaces):
            print(f" {idx}: {iface}")
        print("\nDefaulting to system default interface...")
        detector.run()
    else:
        detector.run(interface=sys.argv[1])
