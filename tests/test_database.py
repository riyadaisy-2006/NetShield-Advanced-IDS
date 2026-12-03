from database.db_manager import DatabaseManager


def test_add_and_retrieve_event(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")

    event_id = db.add_event(
        event_type="PORT_SCAN",
        severity="HIGH",
        description="Multiple ports accessed",
        source_ip="192.168.1.10",
        destination_port=8080,
        protocol="TCP"
    )

    events = db.get_recent_events()

    assert event_id == 1
    assert len(events) == 1
    assert events[0]["event_type"] == "PORT_SCAN"
    assert events[0]["severity"] == "HIGH"


def test_event_status_update(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")

    event_id = db.add_event(
        event_type="TEST_EVENT",
        severity="LOW",
        description="Database status test"
    )

    result = db.update_event_status(
        event_id,
        "RESOLVED"
    )

    assert result is True

    events = db.get_recent_events()

    assert events[0]["status"] == "RESOLVED"


def test_event_count(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")

    db.add_event(
        event_type="TEST_EVENT",
        severity="MEDIUM",
        description="Testing event count"
    )

    assert db.get_event_count() == 1