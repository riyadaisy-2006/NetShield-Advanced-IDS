import logging
from flask import Flask, jsonify, render_template, request

import config
from database.db_manager import DatabaseManager
from detection.engine import ThreatDetectionEngine
from capture.sniffer import NetworkSniffer
from prevention.engine import PreventionEngine


# ==========================================
# LOGGING
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("NetShield")


# ==========================================
# APPLICATION INITIALIZATION
# ==========================================

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

database = DatabaseManager(config.DATABASE_PATH)

detection_engine = ThreatDetectionEngine(
    port_scan_threshold=config.PORT_SCAN_THRESHOLD,
    connection_threshold=config.CONNECTION_THRESHOLD,
    traffic_spike_threshold=config.TRAFFIC_SPIKE_THRESHOLD,
)

prevention_engine = PreventionEngine(
    database_manager=database,
    mode=config.PREVENTION_MODE,
)

sniffer = NetworkSniffer(
    detection_engine=detection_engine,
    interface=config.MONITOR_INTERFACE,
    packet_limit=config.PACKET_LIMIT,
)


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def save_new_alerts():
    """Save newly detected alerts into the database."""

    alerts = sniffer.get_alerts()

    # Database persistence is handled when alerts are
    # processed by the API's alert synchronization logic.
    return alerts


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/")
def dashboard():
    return render_template("index.html")


# ==========================================
# SYSTEM STATUS API
# ==========================================

@app.route("/api/status", methods=["GET"])
def system_status():
    return jsonify({
        "project": config.PROJECT_NAME,
        "version": config.VERSION,
        "status": "online",
        "monitoring": sniffer.get_statistics(),
        "prevention": prevention_engine.get_statistics(),
        "total_events": database.get_event_count(),
        "severity_summary": database.get_severity_summary(),
    })


# ==========================================
# SECURITY EVENTS API
# ==========================================

@app.route("/api/events", methods=["GET"])
def get_events():
    try:
        limit = request.args.get("limit", default=50, type=int)

        if limit is None or not 1 <= limit <= 500:
            return jsonify({
                "error": "Limit must be between 1 and 500"
            }), 400

        return jsonify({
            "events": database.get_recent_events(limit),
            "total": database.get_event_count(),
        })

    except Exception:
        logger.exception("Unable to retrieve security events")
        return jsonify({"error": "Unable to retrieve events"}), 500


# ==========================================
# START NETWORK MONITORING
# ==========================================

@app.route("/api/monitor/start", methods=["POST"])
def start_monitoring():
    try:
        sniffer.start_capture()

        return jsonify({
            "success": True,
            "message": "Network monitoring started",
            "statistics": sniffer.get_statistics(),
        })

    except RuntimeError as error:
        return jsonify({
            "success": False,
            "message": str(error),
        }), 409

    except Exception:
        logger.exception("Unable to start network monitoring")
        return jsonify({
            "success": False,
            "message": "Unable to start monitoring",
        }), 500


# ==========================================
# STOP NETWORK MONITORING
# ==========================================

@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitoring():
    try:
        sniffer.stop_capture()

        return jsonify({
            "success": True,
            "message": "Network monitoring stop requested",
            "statistics": sniffer.get_statistics(),
        })

    except Exception:
        logger.exception("Unable to stop network monitoring")
        return jsonify({
            "success": False,
            "message": "Unable to stop monitoring",
        }), 500


# ==========================================
# SYNCHRONIZE DETECTION ALERTS
# ==========================================

@app.route("/api/alerts/sync", methods=["POST"])
def synchronize_alerts():
    try:
        alerts = save_new_alerts()
        saved_count = 0

        for alert in alerts:
            event_id = database.add_event(
                event_type=alert["event_type"],
                severity=alert["severity"],
                description=alert["description"],
                source_ip=alert["source_ip"],
                destination_port=alert["destination_port"],
                protocol=alert["protocol"],
            )
            saved_count += 1

        return jsonify({
            "success": True,
            "saved_count": saved_count,
        })

    except Exception:
        logger.exception("Alert synchronization failed")
        return jsonify({
            "success": False,
            "message": "Unable to synchronize alerts",
        }), 500


# ==========================================
# SIMULATED IP PREVENTION
# ==========================================

@app.route("/api/prevention/block", methods=["POST"])
def block_ip():
    data = request.get_json(silent=True) or {}

    ip = data.get("ip_address")
    reason = data.get("reason")

    if not ip or not reason:
        return jsonify({
            "success": False,
            "message": "IP address and reason are required",
        }), 400

    try:
        result = prevention_engine.block_ip(ip, reason)

        if result["success"]:
            return jsonify(result), 201

        return jsonify(result), 409

    except ValueError as error:
        return jsonify({
            "success": False,
            "message": str(error),
        }), 400


@app.route("/api/prevention/unblock", methods=["POST"])
def unblock_ip():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip_address")

    if not ip:
        return jsonify({
            "success": False,
            "message": "IP address is required",
        }), 400

    try:
        result = prevention_engine.unblock_ip(ip)

        if result["success"]:
            return jsonify(result), 200

        return jsonify(result), 404

    except ValueError as error:
        return jsonify({
            "success": False,
            "message": str(error),
        }), 400


@app.route("/api/prevention/blocked-ips", methods=["GET"])
def get_blocked_ips():
    return jsonify({
        "blocked_ips": prevention_engine.get_blocked_ips(),
        "statistics": prevention_engine.get_statistics(),
    })


# ==========================================
# APPLICATION ENTRY POINT
# ==========================================

if __name__ == "__main__":
    logger.info(
        "%s v%s is starting",
        config.PROJECT_NAME,
        config.VERSION,
    )

    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=config.DEBUG,
        use_reloader=False,
    )