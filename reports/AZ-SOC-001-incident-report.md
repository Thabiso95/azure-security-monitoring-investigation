# SOC Incident Investigation Report

## AZ-SOC-001 — Suspected Identity Compromise and Privilege Escalation

| Field | Details |
|---|---|
| Case ID | AZ-SOC-001 |
| Investigation Type | Cloud Identity Security |
| Environment | Microsoft Entra ID / Azure Activity Logs |
| Analyst | Security Operations Analyst |
| Investigation Date | 30 December 2026 |
| Event Date | 28 December 2026 |
| Severity | High — Provisional |
| Case Status | Open — Further Investigation Required |
| Evidence Classification | Synthetic data |

---

## 1. Executive Summary

An investigation of synthetic Microsoft Entra ID sign-in logs and Azure Activity Logs identified a sequence of suspicious authentication and privilege-related activities.

Multiple user accounts experienced failed authentication attempts originating from the same source IP address. A successful sign-in for one of the affected accounts was subsequently recorded from that IP address.

Following the successful authentication, two successful Azure role-assignment operations were recorded under the same initiating identity and source IP address.

The recipients of these role assignments were identified through identity inventory enrichment as:

- A temporary operations account.
- An automation service principal.

The identity inventory did not contain matching approval records for the observed role assignments. Consequently, the authorization status remains unknown and requires independent verification.

A separate failed storage-account key-listing operation was also identified and requires further investigation.

The available evidence establishes suspicious authentication activity and subsequent privilege-related changes. However, it does not independently establish account compromise, malicious intent, unauthorized privilege assignment, or data exposure.

The case remains open pending additional evidence and validation.

## 2. Incident Overview

The investigation focused on determining whether suspicious authentication activity was associated with subsequent privilege changes in the Azure environment.

The primary investigative questions were:

1. Were multiple accounts targeted from a common source IP address?
2. Did a successful authentication occur after repeated failures?
3. Were privilege changes recorded after the successful authentication?
4. Who received the assigned roles?
5. Were the role assignments supported by recorded approval evidence?
6. Was there additional activity involving sensitive storage operations?

## 3. Evidence Sources

The investigation used the following synthetic datasets:

| Evidence Source | Purpose |
|---|---|
| `entra_signin_logs.json` | Authentication activity and sign-in outcomes |
| `azure_activity_logs.json` | Azure resource and role-assignment operations |
| `identity_inventory.json` | Identity attributes, existing roles, and approval records |

The investigation also used Python detection logic and KQL queries to identify and correlate suspicious activity.

## 4. Key Findings

### Finding 1 — Suspected Password Spraying

Multiple authentication failures were recorded against different user accounts from the same source IP address.

- Source IP: `198.51.100.24`
- Distinct targeted accounts: 5
- Observed period: 09:00–09:04 UTC
- Detection: Password-spraying pattern

**Assessment:**

The repeated failures across multiple accounts from a common source are consistent with a password-spraying pattern.

The available evidence does not establish whether the activity originated from an attacker, an authorized security test, or another source.

### Finding 2 — Successful Authentication Following Failures

A successful authentication was recorded for `m.jones` following the earlier failures.

- Account: `m.jones`
- Source IP: `198.51.100.24`
- Successful sign-in: 09:05 UTC

**Assessment:**

The successful authentication warrants further investigation because it followed repeated authentication failures from the same source.

The available logs do not establish whether the authentication was legitimate or whether credentials were compromised.

### Finding 3 — Subsequent Privilege Changes

Two successful Azure role-assignment operations were recorded after the successful authentication.

| Time (UTC) | Role | Scope | Recipient |
|---|---|---|---|
| 09:07 | User Access Administrator | Subscription | U010 |
| 09:09 | Contributor | Production-RG | SP001 |

Both operations were associated with:

- Initiating identity: `m.jones`
- Source IP: `198.51.100.24`

**Assessment:**

The matching initiating identity, source IP, and chronological relationship justify investigating these operations together with the preceding authentication activity.

This correlation does not independently prove that the successful sign-in caused the role assignments or that either assignment was unauthorized.

### Finding 4 — Identity Enrichment and Approval Validation

The role-assignment recipients were matched against the synthetic identity inventory.

| Attribute | U010 | SP001 |
|---|---|---|
| Identity | Temporary Operations Account | Automation Service Principal |
| Enabled | True | True |
| Owner | Unknown | Unknown |
| Department | Unknown | Unknown |
| Identity Status | Unverified | Unverified |
| Existing Roles | None recorded | None recorded |
| Approval | Unknown | Unknown |

**Assessment:**

Both identities were found in the inventory, but their ownership and authorization context could not be established.

No exact matching role-and-scope approval record was available.

This is an evidence gap, not proof of unauthorized activity.

### Finding 5 — Failed Storage Account Operation

A separate failed storage operation was recorded:

- Initiating identity: `p.dube`
- Operation: `Microsoft.Storage/storageAccounts/listKeys/action`
- Target: `financebackup01`
- Result: Failed
- Time: 09:12 UTC

**Assessment:**

The attempted key-listing operation involves a sensitive storage-account capability and should be reviewed.

The event was not correlated with the primary authentication and privilege-change sequence because the available identity and source-IP evidence did not support that relationship.

The failure does not establish that storage keys were accessed or that data was exposed.

## 5. Investigation Timeline

All timestamps are in UTC on 28 December 2026.

| Time | Event |
|---|---|
| 08:30 | Successful sign-in for `j.smith` from `192.0.2.50`. |
| 09:00–09:04 | Five failed sign-in attempts across different accounts from `198.51.100.24`. |
| 09:05 | Successful sign-in for `m.jones` from `198.51.100.24`. |
| 09:07 | Successful User Access Administrator role assignment at subscription scope. |
| 09:09 | Successful Contributor role assignment at Production-RG scope. |
| 09:12 | Failed storage-account key-listing operation associated with `p.dube`. |

For additional detail, refer to `investigations/AZ-SOC-001-timeline.md`.

## 6. Risk Assessment

**Provisional Severity: High**

The provisional severity reflects the combination of:

- Authentication failures across multiple accounts.
- A subsequent successful authentication from the same source IP.
- Two successful role-assignment operations.
- Unverified ownership and approval status of the recipient identities.
- Incomplete evidence concerning the storage-account operation.

The severity is provisional because the investigation uses synthetic evidence and lacks sufficient context to establish actual compromise or impact.

### Evidence Confidence

| Assessment | Confidence |
|---|---|
| Multiple authentication failures occurred | High |
| Successful sign-in followed the failures | High |
| Two successful role assignments were recorded | High |
| Events share identity, IP, and temporal context | High |
| Account compromise occurred | Not established |
| Role assignments were unauthorized | Not established |
| Storage data was accessed | Not established |

## 7. Recommended Response Actions

The following actions would be appropriate in a real investigation, subject to organizational procedures and authorization.

### Identity Investigation

1. Validate whether `m.jones` legitimately performed the successful authentication.
2. Review authentication methods, MFA results, device information, and sign-in risk indicators.
3. Investigate the source IP using approved threat intelligence and organizational network records.
4. Review additional sign-in activity before and after the identified events.

### Privilege Investigation

1. Identify the person or service responsible for initiating the role assignments.
2. Verify the business justification for both assignments.
3. Obtain the authoritative approval records.
4. Review subsequent activity performed by U010 and SP001.
5. Determine whether the assigned permissions remain necessary and appropriate.

### Storage Investigation

1. Review the failed `listKeys` operation and surrounding activity.
2. Establish whether other storage operations were attempted.
3. Review storage access logs and relevant audit records.
4. Determine whether sensitive data was accessed or downloaded.

### Containment Considerations

If additional evidence confirms unauthorized access, follow the organization's incident response procedures.

Potential actions may include revoking sessions, resetting credentials, restricting suspicious access, and removing unauthorized role assignments after validating ownership and operational impact.

Preserve relevant evidence before making changes wherever operationally and legally appropriate.

## 8. Evidence Gaps and Outstanding Questions

The following information is required before the investigation can reach a definitive conclusion:

- MFA authentication results.
- Device and application details for the successful sign-in.
- Authoritative identity ownership records.
- Role-assignment approval documentation.
- Historical role assignments and permission changes.
- Activity performed by the recipient identities after assignment.
- Additional storage access and audit logs.
- Confirmation of whether the source IP was expected or authorized.

## 9. Investigation Limitations

This investigation uses synthetic log records and a simulated identity inventory.

The available evidence is limited to the supplied datasets. No live Azure tenant, production identity provider, endpoint telemetry, network infrastructure, or real storage account was accessed.

Event correlation demonstrates relationships between recorded attributes and timestamps. It does not establish causation or malicious intent.

The investigation therefore cannot confirm:

- Successful credential theft.
- Unauthorized account access.
- Actual privilege abuse.
- Data exfiltration.
- Confirmed organizational impact.

## 10. Conclusion

The investigation identified a suspicious sequence involving repeated authentication failures, a subsequent successful sign-in, and two successful Azure role-assignment operations.

Identity enrichment identified the role-assignment recipients, but ownership and approval evidence remain incomplete.

A separate failed storage-account key-listing operation also requires additional review.

The available evidence supports continued investigation and a provisional high-severity classification. It does not support declaring the environment compromised or the incident fully resolved.

**Final Case Status: OPEN — Further Investigation Required.**

---

## 11. Technical Validation

The investigation tooling was tested using automated Python tests.

**Latest recorded test result: 20 passed.**

Test coverage includes authentication detection, event correlation, time-window validation, identity enrichment, approval matching, duplicate identity validation, and preservation of original alert data.

## 12. Project Disclaimer

This report is part of an independently developed cybersecurity portfolio project.

All identities, events, IP addresses, and activity records are synthetic. The report demonstrates security investigation methodology and should not be interpreted as a real-world incident report.