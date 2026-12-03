import os
from pathlib import Path

# ==========================================
# NETSHIELD - CENTRAL CONFIGURATION
# ==========================================

PROJECT_NAME = "NetShield"
VERSION = "1.0.0"
ENVIRONMENT = os.getenv("NETSHIELD_ENV", "development")

# Project directories
BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
REPORTS_DIR = BASE_DIR / "reports"

# Create required directories if missing
DATABASE_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Flask application settings
HOST = "127.0.0.1"
PORT = 5000
DEBUG = ENVIRONMENT == "development"

# Secret key: set NETSHIELD_SECRET_KEY in environment
SECRET_KEY = os.getenv("NETSHIELD_SECRET_KEY")

if not SECRET_KEY and ENVIRONMENT == "production":
    raise RuntimeError(
        "NETSHIELD_SECRET_KEY must be configured in production."
    )

if not SECRET_KEY:
    SECRET_KEY = "development-only-netshield-key"

# Database settings
DATABASE_PATH = DATABASE_DIR / "netshield.db"

# Network monitoring settings
MONITOR_INTERFACE = None
PACKET_LIMIT = 100
CAPTURE_TIMEOUT = 30

# Threat detection thresholds
PORT_SCAN_THRESHOLD = 10
CONNECTION_THRESHOLD = 20
TRAFFIC_SPIKE_THRESHOLD = 100

# Threat severity levels
THREAT_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Security settings
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
MAX_CONTENT_LENGTH = 2 * 1024 * 1024

# Prevention settings
PREVENTION_MODE = "simulation"
ENABLE_AUTOMATIC_BLOCKING = False