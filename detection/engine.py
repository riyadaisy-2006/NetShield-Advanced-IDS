from collections import defaultdict, deque
from datetime import datetime, timezone
from threading import Lock
from ipaddress import ip_address


class ThreatDetectionEngine:
    """
    NetShield threat detection engine.

    Detects:
    1. Port scanning
    2. Repeated connection attempts
    3. Traffic spikes
    """

    def __init__(
        self,
        port_scan_threshold=10,
        connection_threshold=20,
        traffic_spike_threshold=100,
        time_window=60,
    ):
        self.port_scan_threshold = port_scan_threshold
        self.connection_threshold = connection_threshold
        self.traffic_spike_threshold = traffic_spike_threshold
        self.time_window = time_window

        self.port_activity = defaultdict(deque)
        self.connection_activity = defaultdict(deque)
        self.packet_activity = deque()

        self.detected_events = set()
        self.lock = Lock()

    @staticmethod
    def _validate_ip(ip):
        try:
            return str(ip_address(ip))
        except (ValueError, TypeError):
            raise ValueError("Invalid IP address")

    def _cleanup(self, activity, current_time):
        """Remove activity older than the detection window."""
        cutoff = current_time - self.time_window

        while activity and activity[0][0] < cutoff:
            activity.popleft()

    def analyze_packet(
        self,
        source_ip,
        destination_port,
        protocol="TCP",
    ):
        """Analyze packet metadata and return detected alerts."""

        source_ip = self._validate_ip(source_ip)

        if (
            not isinstance(destination_port, int)
            or isinstance(destination_port, bool)
            or not 0 <= destination_port <= 65535
        ):
            raise ValueError("Invalid destination port")

        if protocol not in {"TCP", "UDP", "ICMP", "OTHER"}:
            raise ValueError("Unsupported protocol")

        current_time = datetime.now(
            timezone.utc
        ).timestamp()

        alerts = []

        with self.lock:

            # 1. PORT SCAN DETECTION
            port_activity = self.port_activity[source_ip]

            port_activity.append(
                (current_time, destination_port)
            )

            self._cleanup(port_activity, current_time)

            unique_ports = len({
                port for timestamp, port in port_activity
            })

            if unique_ports >= self.port_scan_threshold:
                event_key = (
                    "PORT_SCAN",
                    source_ip,
                    int(current_time // self.time_window),
                )

                if event_key not in self.detected_events:
                    alerts.append({
                        "event_type": "PORT_SCAN",
                        "source_ip": source_ip,
                        "severity": "HIGH",
                        "description": (
                            f"Source contacted {unique_ports} "
                            "different destination ports "
                            "within the detection window."
                        ),
                        "protocol": protocol,
                        "destination_port": destination_port,
                    })

                    self.detected_events.add(event_key)

            # 2. REPEATED CONNECTION DETECTION
            connection_activity = self.connection_activity[source_ip]

            connection_activity.append(
                (current_time, destination_port)
            )

            self._cleanup(connection_activity, current_time)

            connection_count = len(connection_activity)

            if connection_count >= self.connection_threshold:
                event_key = (
                    "REPEATED_CONNECTIONS",
                    source_ip,
                    int(current_time // self.time_window),
                )

                if event_key not in self.detected_events:
                    alerts.append({
                        "event_type": "REPEATED_CONNECTIONS",
                        "source_ip": source_ip,
                        "severity": "MEDIUM",
                        "description": (
                            f"{connection_count} connection attempts "
                            "observed within the detection window."
                        ),
                        "protocol": protocol,
                        "destination_port": destination_port,
                    })

                    self.detected_events.add(event_key)

            # 3. TRAFFIC SPIKE DETECTION
            self.packet_activity.append(
                (current_time, source_ip)
            )

            self._cleanup(
                self.packet_activity,
                current_time
            )

            packet_count = len(self.packet_activity)

            if packet_count >= self.traffic_spike_threshold:
                event_key = (
                    "TRAFFIC_SPIKE",
                    "GLOBAL",
                    int(current_time // self.time_window),
                )

                if event_key not in self.detected_events:
                    alerts.append({
                        "event_type": "TRAFFIC_SPIKE",
                        "source_ip": source_ip,
                        "severity": "HIGH",
                        "description": (
                            f"{packet_count} packets observed "
                            "within the detection window."
                        ),
                        "protocol": protocol,
                        "destination_port": destination_port,
                    })

                    self.detected_events.add(event_key)

        return alerts

    def reset(self):
        """Reset all in-memory detection activity."""

        with self.lock:
            self.port_activity.clear()
            self.connection_activity.clear()
            self.packet_activity.clear()
            self.detected_events.clear()