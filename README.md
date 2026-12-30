# Azure Security Monitoring & Investigation

**Project ID:** AZ-SOC-001  
**Focus:** Security Operations (SOC) | Azure Cloud Security | Identity Monitoring  
**Environment:** Local Python investigation using synthetic Azure-style security logs

## Project Overview

This project demonstrates a practical security monitoring and investigation workflow using synthetic Microsoft Entra ID sign-in logs, Azure activity logs, and an identity inventory.

The objective is to identify suspicious authentication activity, detect potentially risky privilege changes, correlate related events, enrich identities, and document investigation findings.

The project is designed to demonstrate foundational SOC analyst and cloud security investigation skills through Python automation, KQL detection logic, structured evidence analysis, and automated testing.

## Investigation Objectives

- Validate and process sign-in and Azure activity log records.
- Detect password-spraying patterns across multiple user accounts.
- Identify successful sign-ins following repeated authentication failures.
- Correlate successful authentication events with subsequent role assignments.
- Enrich role-assignment events using an identity inventory.
- Check whether role assignments have matching recorded approval entries.
- Document findings, timelines, evidence gaps, and investigation limitations.

## Detection and Investigation Capabilities

| Capability | Description |
|---|---|
| Password spraying | Identifies repeated authentication failures across multiple accounts from the same IP address within a defined time window. |
| Successful sign-in after failures | Identifies successful authentication following earlier failures for the same user and IP address. |
| Privilege-change correlation | Correlates successful sign-ins with subsequent Azure role-assignment events. |
| Identity enrichment | Matches role-assignment recipients against an identity inventory. |
| Approval validation | Checks for an exact role-and-scope approval record. |
| Data validation | Handles invalid records and detects duplicate identity identifiers. |

## Investigation Scenario

The synthetic investigation contains the following activity:

1. Multiple user accounts experience failed sign-in attempts originating from the same source IP address.
2. A successful sign-in follows the authentication failures.
3. Subsequent Azure activity logs record two successful role assignments associated with the same initiating identity and source IP.
4. The recipients of the role assignments are enriched against an identity inventory.
5. A separate failed storage-account key-listing operation is identified for further investigation.

The investigation correlates events using identity, source IP, operation type, and timestamps.

**Important:** Correlation establishes a relationship between recorded events; it does not independently prove that an account was compromised or that an action was malicious.

## Technical Environment

- Python
- JSON log processing
- Microsoft Entra ID sign-in log concepts
- Azure Activity Log concepts
- Kusto Query Language (KQL)
- Pytest
- Git and GitHub

## Repository Structure

```text
azure-security-monitoring-investigation/
│
├── data/
│   ├── entra_signin_logs.json
│   ├── azure_activity_logs.json
│   └── identity_inventory.json
│
├── detections/
│   ├── password_spray_detection.kql
│   └── privilege_escalation_detection.kql
│
├── investigations/
│   ├── AZ-SOC-001-investigation-notes.md
│   └── AZ-SOC-001-timeline.md
│
├── reports/
│
├── scripts/
│   └── investigate.py
│
├── tests/
│   ├── test_identity_enrichment.py
│   └── test_password_spray.py
│
├── .gitignore
└── README.md
```

## Running the Investigation

Clone the repository:

```bash
git clone https://github.com/Thabiso95/azure-security-monitoring-investigation.git
```

Navigate into the project:

```bash
cd azure-security-monitoring-investigation
```

Run the investigation:

```bash
python scripts/investigate.py
```

Run the automated tests:

```bash
python -m pytest -v
```

## Test Results

The project currently has **20 passing automated tests**.

Testing covers:

- Password-spraying detection.
- Authentication event correlation.
- Time-window validation.
- Source IP matching.
- Role-assignment correlation.
- Identity inventory matching.
- Approval validation.
- Duplicate identity detection.
- Preservation of original alert data.

## Investigation Documentation

The `investigations/` directory contains:

- **Investigation notes:** Evidence analysis, observations, risk considerations, limitations, and outstanding questions.
- **Investigation timeline:** Chronological reconstruction of the synthetic events and their correlation.

## Security and Investigation Considerations

The investigation does not automatically classify missing approval records as unauthorized activity.

An absent approval record is treated as an evidence gap requiring further validation.

Likewise, a successful sign-in followed by privilege changes warrants investigation, but does not by itself establish account compromise.

Additional evidence would be required to determine the full scope and impact of any real incident.

## Scope and Disclaimer

This is an independently developed cybersecurity portfolio project using synthetic data.

It does not connect to a live Azure tenant, access real user accounts, or perform actual cloud security operations.

The project demonstrates investigation techniques and detection logic in a controlled local environment. Its results should not be interpreted as findings from a real organization or production environment.

## Author

**GitHub:** [Thabiso95](https://github.com/Thabiso95)