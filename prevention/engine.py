from ipaddress import ip_address
from datetime import datetime, timezone
from threading import Lock


class PreventionEngine:
    """
    Safe IP prevention manager.

    Default mode is simulation:
    no operating-system firewall rules are changed.
    """

    def __init__(self, database_manager, mode="simulation"):
        if mode not in {"simulation"}:
            raise ValueError(
                "Only simulation mode is currently supported"
            )

        self.database = database_manager
        self.mode = mode
        self._lock = Lock()
        self._blocked_ips = {}

    @staticmethod
    def _validate_ip(value):
        """Validate an IPv4 or IPv6 address."""
        try:
            address = ip_address(value)
        except ValueError:
            raise ValueError("Invalid IP address")

        if address.is_loopback or address.is_unspecified:
            raise ValueError(
                "Loopback and unspecified addresses cannot be blocked"
            )

        return str(address)

    def block_ip(self, ip, reason):
        """
        Add an IP to the simulated block list.

        Returns the result of the operation.
        """
        normalized_ip = self._validate_ip(ip)

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A reason is required")

        with self._lock:
            if normalized_ip in self._blocked_ips:
                return {
                    "success": False,
                    "message": "IP is already in the simulated block list",
                    "ip_address": normalized_ip,
                    "mode": self.mode,
                }

            timestamp = datetime.now(
                timezone.utc
            ).isoformat()

            self._blocked_ips[normalized_ip] = {
                "reason": reason.strip(),
                "created_at": timestamp,
                "active": True,
            }

            return {
                "success": True,
                "message": "IP added to simulated block list",
                "ip_address": normalized_ip,
                "mode": self.mode,
            }

    def unblock_ip(self, ip):
        """Remove an IP from the simulated block list."""
        normalized_ip = self._validate_ip(ip)

        with self._lock:
            if normalized_ip not in self._blocked_ips:
                return {
                    "success": False,
                    "message": "IP is not in the simulated block list",
                    "ip_address": normalized_ip,
                }

            del self._blocked_ips[normalized_ip]

            return {
                "success": True,
                "message": "IP removed from simulated block list",
                "ip_address": normalized_ip,
                "mode": self.mode,
            }

    def get_blocked_ips(self):
        """Return all simulated blocked IP entries."""
        with self._lock:
            return [
                {
                    "ip_address": ip,
                    **details,
                }
                for ip, details in self._blocked_ips.items()
            ]

    def is_blocked(self, ip):
        """Check whether an IP is in the simulated block list."""
        normalized_ip = self._validate_ip(ip)

        with self._lock:
            return normalized_ip in self._blocked_ips

    def get_statistics(self):
        """Return prevention engine status."""
        with self._lock:
            return {
                "mode": self.mode,
                "total_blocked_ips": len(self._blocked_ips),
                "automatic_blocking": False,
                "firewall_modified": False,
            }