
import pytest

from scripts.investigate import enrich_role_assignments


def make_alert(
    recipient_id="U010",
    role_name="User Access Administrator",
    scope="Subscription",
):
    return {
        "recipient_id": recipient_id,
        "role_name": role_name,
        "scope": scope,
        "initiated_by": "m.jones",
    }


def make_inventory(
    principal_id="U010",
    approved_role_assignments=None,
):
    return [
        {
            "principal_id": principal_id,
            "display_name": "Temporary Operations Account",
            "owner": "Unknown",
            "department": "Unknown",
            "enabled": True,
            "identity_status": "Unverified",
            "existing_roles": [],
            "approved_role_assignments": (
                approved_role_assignments
                if approved_role_assignments is not None
                else []
            ),
        }
    ]


def test_known_recipient_is_enriched():
    alerts = [make_alert()]
    inventory = make_inventory()

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["inventory_status"] == "Found"
    assert result[0]["display_name"] == "Temporary Operations Account"


def test_unknown_recipient_is_not_found():
    alerts = [make_alert(recipient_id="UNKNOWN")]
    inventory = make_inventory()

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["inventory_status"] == "Not found"
    assert result[0]["display_name"] == "Unknown"


def test_matching_role_and_scope_finds_approval():
    alerts = [make_alert()]
    inventory = make_inventory(
        approved_role_assignments=[
            {
                "role": "User Access Administrator",
                "scope": "Subscription",
            }
        ]
    )

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["authorization"] == "Recorded approval found"


def test_same_role_with_different_scope_does_not_match():
    alerts = [make_alert(scope="Subscription")]
    inventory = make_inventory(
        approved_role_assignments=[
            {
                "role": "User Access Administrator",
                "scope": "Resource Group",
            }
        ]
    )

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["authorization"] == (
        "Unknown - no matching recorded approval"
    )


def test_same_scope_with_different_role_does_not_match():
    alerts = [make_alert(role_name="Contributor")]
    inventory = make_inventory(
        approved_role_assignments=[
            {
                "role": "User Access Administrator",
                "scope": "Subscription",
            }
        ]
    )

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["authorization"] == (
        "Unknown - no matching recorded approval"
    )


def test_empty_approval_list_returns_unknown():
    alerts = [make_alert()]
    inventory = make_inventory(approved_role_assignments=[])

    result = enrich_role_assignments(alerts, inventory)

    assert result[0]["authorization"] == (
        "Unknown - no matching recorded approval"
    )


def test_duplicate_principal_ids_raise_error():
    alerts = [make_alert()]
    inventory = make_inventory() + make_inventory()

    with pytest.raises(ValueError):
        enrich_role_assignments(alerts, inventory)


def test_multiple_recipients_are_enriched():
    alerts = [
        make_alert(recipient_id="U010"),
        make_alert(recipient_id="SP001"),
    ]

    inventory = [
        {
            "principal_id": "U010",
            "display_name": "Temporary Operations Account",
            "owner": "Unknown",
            "department": "Unknown",
            "enabled": True,
            "identity_status": "Unverified",
            "existing_roles": [],
            "approved_role_assignments": [],
        },
        {
            "principal_id": "SP001",
            "display_name": "Automation Service Principal",
            "owner": "Unknown",
            "department": "Unknown",
            "enabled": True,
            "identity_status": "Unverified",
            "existing_roles": [],
            "approved_role_assignments": [],
        },
    ]

    result = enrich_role_assignments(alerts, inventory)

    assert len(result) == 2
    assert result[0]["display_name"] == "Temporary Operations Account"
    assert result[1]["display_name"] == "Automation Service Principal"


def test_original_alert_is_not_modified():
    alert = make_alert()
    original_alert = alert.copy()

    enrich_role_assignments([alert], make_inventory())

    assert alert == original_alert


def test_empty_alert_list_returns_empty_list():
    result = enrich_role_assignments([], make_inventory())

    assert result == []
