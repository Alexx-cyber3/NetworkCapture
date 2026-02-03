from scapy.all import sniff
from modules.logger import TrafficLogger

class TrafficCapturer:
    def __init__(self, interface=None, packet_callback=None):
        self.interface = interface
        self.packet_callback = packet_callback

    def start_capture(self, count=0):
        TrafficLogger.log_info(f"Starting packet capture on {self.interface if self.interface else 'default interface'}...")
        try:
            sniff(iface=self.interface, prn=self.packet_callback, store=0, count=count)
        except Exception as e:
            TrafficLogger.log_warning(f"Error during capture: {e}")

    @staticmethod
    def get_interfaces():
        from scapy.all import get_if_list
        return get_if_list()
