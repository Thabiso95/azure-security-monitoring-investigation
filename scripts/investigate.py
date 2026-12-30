import json
from datetime import datetime, timedelta
from pathlib import Path


# ============================================================
# PROJECT CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SIGNIN_LOGS = PROJECT_ROOT / "data" / "entra_signin_logs.json"
ACTIVITY_LOGS = PROJECT_ROOT / "data" / "azure_activity_logs.json"
IDENTITY_INVENTORY = PROJECT_ROOT / "data" / "identity_inventory.json"


# ============================================================
# LOG COLLECTION
# ============================================================

def load_signin_logs():
    """Load synthetic Entra ID sign-in events."""

    with open(SIGNIN_LOGS, "r", encoding="utf-8") as file:
        return json.load(file)


def load_activity_logs():
    """Load synthetic Azure Activity Log events."""

    with open(ACTIVITY_LOGS, "r", encoding="utf-8") as file:
        return json.load(file)


def load_identity_inventory():
    """Load synthetic identity inventory records."""

    with open(
        IDENTITY_INVENTORY,
        "r",
        encoding="utf-8"
    ) as file:
        return json.load(file)


def parse_timestamp(timestamp):
    """Convert an ISO timestamp into a datetime object."""

    return datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )


# ============================================================
# DETECTION 1: PASSWORD SPRAYING
# ============================================================

def detect_password_spraying(events):
    """
    Detect five or more distinct accounts receiving failed
    sign-in attempts from the same IP within ten minutes.
    """

    failed_events = [
        event for event in events
        if event["result"].lower() == "failure"
    ]

    ip_activity = {}

    for event in failed_events:
        ip = event["source_ip"]
        timestamp = parse_timestamp(event["timestamp"])

        if ip not in ip_activity:
            ip_activity[ip] = []

        ip_activity[ip].append({
            "user": event["user"],
            "timestamp": timestamp
        })

    alerts = []

    for ip, attempts in ip_activity.items():

        attempts.sort(key=lambda item: item["timestamp"])

        for first_attempt in attempts:

            window_end = (
                first_attempt["timestamp"]
                + timedelta(minutes=10)
            )

            window_users = {
                attempt["user"]
                for attempt in attempts
                if first_attempt["timestamp"]
                <= attempt["timestamp"]
                <= window_end
            }

            if len(window_users) >= 5:

                alerts.append({
                    "source_ip": ip,
                    "targeted_accounts": len(window_users),
                    "users": sorted(window_users),
                    "window_start": (
                        first_attempt["timestamp"].isoformat()
                    ),
                    "window_end": window_end.isoformat()
                })

                break

    return alerts


# ============================================================
# DETECTION 2: SUCCESSFUL SIGN-IN AFTER FAILED ATTEMPTS
# ============================================================

def detect_success_after_failures(events):
    """
    Detect a successful sign-in when the same account and IP
    had failed sign-in attempts during the preceding ten minutes.
    """

    alerts = []
    failed_accounts = {}

    for event in events:

        if event["result"].lower() != "failure":
            continue

        key = (
            event["user"],
            event["source_ip"]
        )

        timestamp = parse_timestamp(
            event["timestamp"]
        )

        failed_accounts.setdefault(
            key, []
        ).append(timestamp)

    for event in events:

        if event["result"].lower() != "success":
            continue

        key = (
            event["user"],
            event["source_ip"]
        )

        success_time = parse_timestamp(
            event["timestamp"]
        )

        previous_failures = [
            failure_time
            for failure_time in failed_accounts.get(
                key, []
            )
            if timedelta(0)
            < success_time - failure_time
            <= timedelta(minutes=10)
        ]

        if previous_failures:

            alerts.append({
                "user": event["user"],
                "source_ip": event["source_ip"],
                "successful_signin": event["timestamp"],
                "previous_failures": len(previous_failures)
            })

    return alerts


# ============================================================
# DETECTION 3: SIGN-IN TO PRIVILEGE ASSIGNMENT CORRELATION
# ============================================================

def correlate_signins_with_role_assignments(
    signin_events,
    activity_events
):
    """
    Correlate successful sign-ins with successful role assignments
    by the same user and IP within the following fifteen minutes.
    """

    alerts = []

    for signin in signin_events:

        if signin["result"].lower() != "success":
            continue

        signin_time = parse_timestamp(
            signin["timestamp"]
        )

        for activity in activity_events:

            if activity["result"].lower() != "success":
                continue

            if activity["operation"].lower() != (
                "microsoft.authorization/roleassignments/write"
            ):
                continue

            if (
                signin["user"].lower()
                != activity["initiated_by"].lower()
            ):
                continue

            if (
                signin["source_ip"]
                != activity["source_ip"]
            ):
                continue

            activity_time = parse_timestamp(
                activity["timestamp"]
            )

            time_difference = (
                activity_time - signin_time
            ).total_seconds() / 60

            if (
                time_difference < 0
                or time_difference > 15
            ):
                continue

            properties = activity.get(
                "properties", {}
            )

            alerts.append({
                "user": signin["user"],
                "source_ip": signin["source_ip"],
                "signin_time": signin["timestamp"],
                "activity_id": activity["event_id"],
                "activity_time": activity["timestamp"],
                "target": activity["target"],
                "details": activity["details"],
                "minutes_after_signin": time_difference,
                "recipient_id": properties.get(
                    "principalId", "Unknown"
                ),
                "recipient_type": properties.get(
                    "principalType", "Unknown"
                ),
                "role_name": properties.get(
                    "roleName", "Unknown"
                ),
                "scope": properties.get(
                    "scope", "Unknown"
                )
            })

    return alerts


# ============================================================
# IDENTITY ENRICHMENT
# ============================================================

def enrich_role_assignments(
    role_alerts,
    inventory
):
    """
    Enrich correlated role assignments using identity inventory.

    Missing approval evidence is treated as unknown rather
    than proof that an assignment was unauthorised.
    """

    identity_index = {}

    # Build a lookup dictionary for principal IDs.

    for identity in inventory:

        principal_id = identity["principal_id"]

        if principal_id in identity_index:

            raise ValueError(
                f"Duplicate principal ID: {principal_id}"
            )

        identity_index[principal_id] = identity

    enriched_alerts = []

    for alert in role_alerts:

        enriched_alert = alert.copy()

        recipient_id = alert["recipient_id"]

        identity = identity_index.get(
            recipient_id
        )

        # ----------------------------------------------------
        # RECIPIENT NOT FOUND IN INVENTORY
        # ----------------------------------------------------

        if identity is None:

            enriched_alert.update({
                "inventory_status": "Not found",
                "display_name": "Unknown",
                "owner": "Unknown",
                "department": "Unknown",
                "account_enabled": None,
                "identity_status": "Unknown",
                "existing_roles": [],
                "authorization": (
                    "Unknown - recipient not in inventory"
                )
            })

        # ----------------------------------------------------
        # RECIPIENT FOUND IN INVENTORY
        # ----------------------------------------------------

        else:

            approved_assignments = identity.get(
                "approved_role_assignments", []
            )

            approval_found = any(
                isinstance(assignment, dict)
                and assignment.get("role")
                == alert["role_name"]
                and assignment.get("scope")
                == alert["scope"]
                and alert["role_name"] != "Unknown"
                and alert["scope"] != "Unknown"
                for assignment in approved_assignments
            )

            if approval_found:

                authorization = (
                    "Recorded approval found"
                )

            else:

                authorization = (
                    "Unknown - no matching recorded approval"
                )

            enriched_alert.update({
                "inventory_status": "Found",
                "display_name": identity.get(
                    "display_name", "Unknown"
                ),
                "owner": identity.get(
                    "owner", "Unknown"
                ),
                "department": identity.get(
                    "department", "Unknown"
                ),
                "account_enabled": identity.get(
                    "account_enabled"
                ),
                "identity_status": identity.get(
                    "identity_status", "Unknown"
                ),
                "existing_roles": identity.get(
                    "existing_roles", []
                ),
                "authorization": authorization
            })

        enriched_alerts.append(
            enriched_alert
        )

    return enriched_alerts


# ============================================================
# MAIN INVESTIGATION
# ============================================================

def main():

    events = load_signin_logs()
    activity_events = load_activity_logs()
    inventory = load_identity_inventory()

    # --------------------------------------------------------
    # SIGN-IN LOG VALIDATION
    # --------------------------------------------------------

    print("=" * 60)
    print("AZ-SOC-001: SIGN-IN LOG VALIDATION")
    print("=" * 60)

    print(
        f"Total sign-in events loaded: {len(events)}"
    )

    print(
        f"Total activity events loaded: {len(activity_events)}"
    )

    print(
        f"Total identities loaded: {len(inventory)}"
    )

    for event in events:

        print(
            f"{event['event_id']} | "
            f"{event['timestamp']} | "
            f"{event['user']} | "
            f"{event['result']} | "
            f"{event['source_ip']}"
        )

    # --------------------------------------------------------
    # PASSWORD SPRAYING DETECTION
    # --------------------------------------------------------

    print("\n" + "=" * 60)
    print("PASSWORD SPRAYING DETECTION")
    print("=" * 60)

    spray_alerts = detect_password_spraying(
        events
    )

    if not spray_alerts:

        print(
            "No password spraying activity detected."
        )

    for alert in spray_alerts:

        print(
            f"[ALERT] Suspicious source IP: "
            f"{alert['source_ip']}"
        )

        print(
            f"Targeted accounts: "
            f"{alert['targeted_accounts']}"
        )

        print(
            f"Users: {', '.join(alert['users'])}"
        )

        print(
            f"Window start: {alert['window_start']}"
        )

        print(
            f"Window end: {alert['window_end']}"
        )

    # --------------------------------------------------------
    # SUCCESSFUL SIGN-IN AFTER FAILED ATTEMPTS
    # --------------------------------------------------------

    print("\n" + "=" * 60)
    print(
        "SUCCESSFUL SIGN-IN AFTER FAILED ATTEMPTS"
    )
    print("=" * 60)

    correlation_alerts = (
        detect_success_after_failures(events)
    )

    if not correlation_alerts:

        print(
            "No matching successful sign-ins detected."
        )

    for alert in correlation_alerts:

        print(
            f"[ALERT] User: {alert['user']}"
        )

        print(
            f"Source IP: {alert['source_ip']}"
        )

        print(
            f"Previous failures: "
            f"{alert['previous_failures']}"
        )

        print(
            f"Successful sign-in: "
            f"{alert['successful_signin']}"
        )

    # --------------------------------------------------------
    # SIGN-IN TO PRIVILEGE ASSIGNMENT CORRELATION
    # --------------------------------------------------------

    print("\n" + "=" * 60)
    print(
        "SIGN-IN TO PRIVILEGE ASSIGNMENT CORRELATION"
    )
    print("=" * 60)

    role_alerts = (
        correlate_signins_with_role_assignments(
            events,
            activity_events
        )
    )

    # Enrich existing correlation results.
    # This does not change the detection itself.

    enriched_role_alerts = enrich_role_assignments(
        role_alerts,
        inventory
    )

    if not enriched_role_alerts:

        print(
            "No matching role assignment activity detected."
        )

    for alert in enriched_role_alerts:

        print(
            f"[ALERT] Initiated by: {alert['user']}"
        )

        print(
            f"Source IP: {alert['source_ip']}"
        )

        print(
            f"Activity ID: {alert['activity_id']}"
        )

        print(
            f"Operation target: {alert['target']}"
        )

        print(
            f"Details: {alert['details']}"
        )

        # ----------------------------------------------------
        # ROLE ASSIGNMENT DETAILS
        # ----------------------------------------------------

        print("\nROLE ASSIGNMENT DETAILS")

        print(
            f"Recipient ID: {alert['recipient_id']}"
        )

        print(
            f"Recipient type: {alert['recipient_type']}"
        )

        print(
            f"Assigned role: {alert['role_name']}"
        )

        print(
            f"Assignment scope: {alert['scope']}"
        )

        # ----------------------------------------------------
        # IDENTITY ENRICHMENT DETAILS
        # ----------------------------------------------------

        print("\nIDENTITY ENRICHMENT")

        print(
            f"Inventory status: "
            f"{alert['inventory_status']}"
        )

        print(
            f"Display name: "
            f"{alert['display_name']}"
        )

        print(
            f"Owner: {alert['owner']}"
        )

        print(
            f"Department: {alert['department']}"
        )

        print(
            f"Account enabled: "
            f"{alert['account_enabled']}"
        )

        print(
            f"Identity status: "
            f"{alert['identity_status']}"
        )

        existing_roles = (
            alert["existing_roles"]
        )

        if existing_roles:

            print(
                f"Existing roles: "
                f"{', '.join(existing_roles)}"
            )

        else:

            print(
                "Existing roles: None recorded"
            )

        print(
            f"Authorisation: "
            f"{alert['authorization']}"
        )

        # ----------------------------------------------------
        # EVENT TIMING
        # ----------------------------------------------------

        print("\nEVENT TIMING")

        print(
            f"Sign-in time: "
            f"{alert['signin_time']}"
        )

        print(
            f"Activity time: "
            f"{alert['activity_time']}"
        )

        print(
            f"Minutes after sign-in: "
            f"{alert['minutes_after_signin']}"
        )

        print("-" * 60)


# ============================================================
# SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()