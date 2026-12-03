from detection.engine import ThreatDetectionEngine


def test_port_scan_detection():
    engine = ThreatDetectionEngine(
        port_scan_threshold=3,
        connection_threshold=100,
        traffic_spike_threshold=100
    )

    engine.analyze_packet("192.168.1.10", 80)
    engine.analyze_packet("192.168.1.10", 443)

    alerts = engine.analyze_packet(
        "192.168.1.10", 8080
    )

    assert any(
        alert["event_type"] == "PORT_SCAN"
        for alert in alerts
    )


def test_repeated_connection_detection():
    engine = ThreatDetectionEngine(
        port_scan_threshold=100,
        connection_threshold=3,
        traffic_spike_threshold=100
    )

    engine.analyze_packet("192.168.1.20", 80)
    engine.analyze_packet("192.168.1.20", 80)

    alerts = engine.analyze_packet(
        "192.168.1.20", 80
    )

    assert any(
        alert["event_type"] == "REPEATED_CONNECTIONS"
        for alert in alerts
    )