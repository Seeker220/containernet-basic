import logging
from scapy.all import sniff
from threading import Thread, Event
import queue

logger = logging.getLogger(__name__)

class PacketCapture:
    def __init__(self, interface, packet_queue, target_ip=None):
        """
        Initialize the packet capture module.
        
        Args:
            interface (str): Network interface to sniff on.
            packet_queue (queue.Queue): Queue to push captured packets to.
            target_ip (str, optional): IP address to filter for.
        """
        self.interface = interface
        self.packet_queue = packet_queue
        self.target_ip = target_ip
        self.stop_event = Event()
        self.capture_thread = None

    def start(self):
        """Start the packet capture in a separate thread."""
        logger.info(f"Starting packet capture on {self.interface}")
        self.capture_thread = Thread(target=self._capture_loop)
        self.capture_thread.daemon = True
        self.capture_thread.start()

    def stop(self):
        """Stop the packet capture."""
        logger.info("Stopping packet capture...")
        self.stop_event.set()
        if self.capture_thread and self.capture_thread.is_alive():
            # Scapy sniff is blocking, so the thread might not exit immediately 
            # unless a packet is received or timeout occurs.
            # We rely on the stop_filter in sniff.
            self.capture_thread.join(timeout=2)

    def _capture_loop(self):
        """Internal loop to sniff packets."""
        try:
            # Build filter string
            filter_str = f"host {self.target_ip}" if self.target_ip else None
            
            sniff(
                iface=self.interface,
                filter=filter_str,
                prn=self._process_packet,
                store=0,  # Do not store packets in memory
                stop_filter=lambda x: self.stop_event.is_set()
            )
        except Exception as e:
            logger.error(f"Error in packet capture: {e}")

    def _process_packet(self, packet):
        """Callback for each captured packet."""
        if self.stop_event.is_set():
            return
        try:
            self.packet_queue.put(packet)
        except Exception as e:
            logger.error(f"Error queuing packet: {e}")
