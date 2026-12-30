from datetime import datetime, timedelta

from scripts.investigate import (
    detect_password_spraying,
    detect_success_after_failures,
    correlate_signins_with_role_assignments
)

# ============================================================
# PASSWORD SPRAYING TESTS
# ============================================================

def test_detects_password_spraying_within_10_minutes():
    events = []

    for i in range(5):
        events.append({
            "user": f"user{i}",
            "source_ip": "198.51.100.24",
            "timestamp": f"2026-12-28T09:0{i}:00Z",
            "result": "Failure"
        })

    alerts = detect_password_spraying(events)

    assert len(alerts) == 1
    assert alerts[0]["targeted_accounts"] == 5

def test_ignores_attempts_outside_10_minute_window():
    events = []
    start_time = datetime(2026, 12, 28, 9, 0)

    for i in range(5):
        timestamp = start_time + timedelta(minutes=i * 15)

        events.append({
            "user": f"user{i}",
            "source_ip": "198.51.100.24",
            "timestamp": timestamp.isoformat() + "Z",
            "result": "Failure"
        })

    alerts = detect_password_spraying(events)

    assert alerts == []

# ============================================================
# SUCCESSFUL SIGN-IN AFTER FAILED ATTEMPTS
# ============================================================

def test_detects_successful_signin_after_failure():
    events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "timestamp": "2026-12-28T09:00:00Z",
            "result": "Failure"
        },
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "timestamp": "2026-12-28T09:05:00Z",
            "result": "Success"
        }
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["user"] == "m.jones"
    assert alerts[0]["previous_failures"] == 1

def test_does_not_flag_success_before_failure():
    events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "timestamp": "2026-12-28T09:00:00Z",
            "result": "Success"
        },
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "timestamp": "2026-12-28T09:05:00Z",
            "result": "Failure"
        }
    ]

    alerts = detect_success_after_failures(events)

    assert alerts == []

def test_does_not_correlate_different_source_ips():
    events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "timestamp": "2026-12-28T09:00:00Z",
            "result": "Failure"
        },
        {
            "user": "m.jones",
            "source_ip": "192.0.2.50",
            "timestamp": "2026-12-28T09:05:00Z",
            "result": "Success"
        }
    ]

    alerts = detect_success_after_failures(events)

    assert alerts == []

# ============================================================
# SIGN-IN TO ROLE ASSIGNMENT CORRELATION TESTS
# ============================================================

def test_correlates_matching_signin_and_role_assignment():
    signin_events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "timestamp": "2026-12-28T09:05:00Z"
        }
    ]

    activity_events = [
        {
            "event_id": "ACTIVITY-001",
            "initiated_by": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "operation": "Microsoft.Authorization/roleAssignments/write",
            "timestamp": "2026-12-28T09:07:00Z",
            "target": "Subscription",
            "details": "Role assignment created: User Access Administrator"
        }
    ]

    results = correlate_signins_with_role_assignments(
        signin_events, activity_events
    )

    assert len(results) == 1
    assert results[0]["user"] == "m.jones"
    assert results[0]["activity_id"] == "ACTIVITY-001"
    assert results[0]["minutes_after_signin"] == 2.0

def test_ignores_role_assignment_from_different_ip():
    signin_events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "timestamp": "2026-12-28T09:05:00Z"
        }
    ]

    activity_events = [
        {
            "event_id": "ACTIVITY-001",
            "initiated_by": "m.jones",
            "source_ip": "192.0.2.50",
            "result": "Success",
            "operation": "Microsoft.Authorization/roleAssignments/write",
            "timestamp": "2026-12-28T09:07:00Z",
            "target": "Subscription",
            "details": "Role assignment created"
        }
    ]

    results = correlate_signins_with_role_assignments(
        signin_events, activity_events
    )

    assert results == []

def test_ignores_role_assignment_before_signin():
    signin_events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "timestamp": "2026-12-28T09:05:00Z"
        }
    ]

    activity_events = [
        {
            "event_id": "ACTIVITY-001",
            "initiated_by": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "operation": "Microsoft.Authorization/roleAssignments/write",
            "timestamp": "2026-12-28T09:03:00Z",
            "target": "Subscription",
            "details": "Role assignment created"
        }
    ]

    results = correlate_signins_with_role_assignments(
        signin_events, activity_events
    )

    assert results == []

def test_ignores_failed_role_assignment():
    signin_events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "timestamp": "2026-12-28T09:05:00Z"
        }
    ]

    activity_events = [
        {
            "event_id": "ACTIVITY-001",
            "initiated_by": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Failure",
            "operation": "Microsoft.Authorization/roleAssignments/write",
            "timestamp": "2026-12-28T09:07:00Z",
            "target": "Subscription",
            "details": "Role assignment failed"
        }
    ]

    results = correlate_signins_with_role_assignments(
        signin_events, activity_events
    )

    assert results == []

def test_ignores_role_assignment_outside_15_minute_window():
    signin_events = [
        {
            "user": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "timestamp": "2026-12-28T09:05:00Z"
        }
    ]

    activity_events = [
        {
            "event_id": "ACTIVITY-001",
            "initiated_by": "m.jones",
            "source_ip": "198.51.100.24",
            "result": "Success",
            "operation": "Microsoft.Authorization/roleAssignments/write",
            "timestamp": "2026-12-28T09:21:00Z",
            "target": "Subscription",
            "details": "Role assignment created"
        }
    ]

    results = correlate_signins_with_role_assignments(
        signin_events, activity_events
    )

    assert results == []