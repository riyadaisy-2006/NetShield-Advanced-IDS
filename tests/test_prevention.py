from database.db_manager import DatabaseManager
from prevention.engine import PreventionEngine


def test_simulated_ip_blocking(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    engine = PreventionEngine(db, mode="simulation")

    result = engine.block_ip(
        "203.0.113.10",
        "Suspicious activity"
    )

    assert result["success"] is True
    assert engine.is_blocked("203.0.113.10")


def test_simulated_ip_unblocking(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    engine = PreventionEngine(db, mode="simulation")

    engine.block_ip(
        "203.0.113.20",
        "Test activity"
    )

    result = engine.unblock_ip("203.0.113.20")

    assert result["success"] is True
    assert engine.is_blocked("203.0.113.20") is False


def test_invalid_ip_rejected(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    engine = PreventionEngine(db, mode="simulation")

    try:
        engine.block_ip("invalid-ip", "Test")
        assert False, "Invalid IP should be rejected"
    except ValueError:
        assert True