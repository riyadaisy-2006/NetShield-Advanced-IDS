import logging
import threading
from typing import Optional

from scapy.all import sniff, IP, TCP, UDP, ICMP

logger = logging.getLogger(__name__)


class NetworkSniffer:
    """
    Captures network packets from an authorized interface.

    This module observes traffic only. It does not modify,
    block, or transmit network packets.
    """

    def __init__(
        self,
        detection_engine,
        interface: Optional[str] = None,
        packet_limit: int = 100,
    ):
        if not isinstance(packet_limit, int) or packet_limit < 1:
            raise ValueError("packet_limit must be a positive integer")

        self.detection_engine = detection_engine
        self.interface = interface
        self.packet_limit = packet_limit

        self._stop_event = threading.Event()
        self._capture_thread = None
        self._alerts = []
        self._lock = threading.Lock()

        self.packets_processed = 0
        self.packets_ignored = 0

    def _process_packet(self, packet):
        """Extract supported packet metadata and analyze it."""

        try:
            if IP not in packet:
                self.packets_ignored += 1
                return

            source_ip = packet[IP].src

            if TCP in packet:
                protocol = "TCP"
                destination_port = int(packet[TCP].dport)

            elif UDP in packet:
                protocol = "UDP"
                destination_port = int(packet[UDP].dport)

            elif ICMP in packet:
                protocol = "ICMP"
                destination_port = 0

            else:
                protocol = "OTHER"
                destination_port = 0

            alerts = self.detection_engine.analyze_packet(
                source_ip=source_ip,
                destination_port=destination_port,
                protocol=protocol,
            )

            with self._lock:
                self.packets_processed += 1
                self._alerts.extend(alerts)

        except Exception:
            self.packets_ignored += 1
            logger.exception("Failed to process captured packet")

    def start_capture(self):
        """
        Start packet capture.

        Use only on a network you own or have permission to monitor.
        """
        if self._capture_thread and self._capture_thread.is_alive():
            raise RuntimeError("Packet capture is already running")

        self._stop_event.clear()

        def capture_worker():
            try:
                sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    store=False,
                    count=self.packet_limit,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except Exception:
                logger.exception("Network packet capture failed")

        self._capture_thread = threading.Thread(
            target=capture_worker,
            name="NetShieldPacketCapture",
            daemon=True,
        )

        self._capture_thread.start()

    def stop_capture(self):
        """Request capture shutdown."""
        self._stop_event.set()

        if self._capture_thread:
            self._capture_thread.join(timeout=5)

    def get_alerts(self):
        """Return a copy of detected alerts."""
        with self._lock:
            return list(self._alerts)

    def get_statistics(self):
        """Return packet processing statistics."""
        with self._lock:
            return {
                "packets_processed": self.packets_processed,
                "packets_ignored": self.packets_ignored,
                "alerts_detected": len(self._alerts),
                "capture_running": bool(
                    self._capture_thread
                    and self._capture_thread.is_alive()
                ),
            }