"""Audit log tests."""

import sqlite3


def test_audit_chain_verification_passes_for_normal_usage(service):
    service.create_user(
        user_id="u3001",
        name="Casey Brooks",
        department="Security",
        role="security_engineer",
        manager="Rae Thompson",
    )

    assert service.verify_audit()["audit_chain_valid"] is True


def test_audit_log_rejects_updates(service):
    service.create_user(
        user_id="u3002",
        name="Devon Price",
        department="Security",
        role="security_engineer",
        manager="Rae Thompson",
    )

    try:
        service.store.connection.execute(
            "UPDATE audit_events SET actor = ? WHERE event_id = 1",
            ("tampered",),
        )
    except sqlite3.IntegrityError as exc:
        assert "immutable" in str(exc)
    else:
        raise AssertionError("Expected immutable audit trigger to block updates.")

