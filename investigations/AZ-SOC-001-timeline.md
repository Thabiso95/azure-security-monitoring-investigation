# AZ-SOC-001 — Event Timeline

**Date:** 28 December 2026

**Timezone:** UTC

**Source:** Synthetic Entra ID sign-in logs and Azure Activity Logs

## 1. Chronological Event Record

| Time (UTC) | Event | Identity | Source IP |
|---|---|---|---|
| 09:00 | Failed sign-in | m.jones | 198.51.100.24 |
| 09:01 | Failed sign-in | p.dube | 198.51.100.24 |
| 09:02 | Failed sign-in | s.brown | 198.51.100.24 |
| 09:03 | Failed sign-in | d.miller | 198.51.100.24 |
| 09:04 | Failed sign-in | l.adams | 198.51.100.24 |
| 09:05 | Successful sign-in | m.jones | 198.51.100.24 |
| 09:07 | User Access Administrator role assignment created | m.jones | 198.51.100.24 |
| 09:09 | Contributor role assignment created | m.jones | 198.51.100.24 |
| 09:12 | Storage-account key retrieval failed | p.dube | 192.0.2.50 |

## 2. Timeline Analysis

1. Five failed sign-ins targeted five different accounts from the same source IP within four minutes.
2. A successful sign-in for `m.jones` followed one minute after the final recorded failure.
3. A successful User Access Administrator role assignment followed two minutes after the successful sign-in.
4. A successful Contributor role assignment followed two minutes after the first role assignment.
5. A separate failed storage-account key retrieval attempt occurred three minutes after the second role assignment.

## 3. Authentication and Privilege Correlation

The successful authentication and both role-assignment operations share:

- Initiating identity: `m.jones`
- Source IP: `198.51.100.24`
- Successful operation results

The investigation script correlated both role assignments with the successful sign-in.

This establishes a temporal and source-IP relationship. It does not prove that the account was compromised or that the role changes were unauthorised.

## 4. Identity Enrichment Results

Following event correlation, the two role-assignment recipients were checked against the synthetic identity inventory.

| Recipient ID | Display name | Inventory status | Identity status | Approval assessment |
|---|---|---|---|---|
| U010 | Temporary Operations Account | Found | Unverified | Unknown — no matching recorded approval |
| SP001 | Automation Service Principal | Found | Unverified | Unknown — no matching recorded approval |

Additional observations:

- Both identities are marked as enabled in the supplied inventory.
- Both have unknown ownership and department information.
- Neither has recorded existing roles in the supplied inventory.
- No exact matching role-and-scope approval was found for either assignment.

**Assessment:** The recipient identities were identified, but their ownership, purpose and authorisation remain unverified. Missing approval records do not independently establish unauthorised activity.

Identity enrichment is an investigation activity performed after the logged events. It is not an additional timestamped Azure event.

## 5. Separate Storage Account Event

The failed storage-account key retrieval attempt involved:

- Identity: `p.dube`
- Target: `financebackup01`
- Source IP: `192.0.2.50`
- Result: Failed

This event involves a different identity and source IP from the authentication and role-assignment sequence.

No direct relationship has been established between these activities.

## 6. Evidence Gaps

- MFA authentication details.
- Device and session information.
- Source IP reputation and ownership.
- Verified ownership and business purpose of U010 and SP001.
- Administrator approval and change-management records.
- Subsequent resource-access activity.
- Evidence of data access, modification or exfiltration.
- Additional context surrounding the failed storage-account key retrieval.

## 7. Current Assessment

**Provisional severity: High**

The repeated authentication failures, subsequent successful authentication and correlated privileged role assignments warrant further investigation.

The recipient identities have been identified in the supplied inventory, but authorisation remains unknown.

No confirmed compromise, malicious intent or unauthorised privilege escalation has been established.

**Investigation status:** Initial detection, correlation and identity enrichment completed. Further validation required.

**Evidence classification:** Synthetic data. All IP addresses are reserved documentation addresses. No live Azure tenant was accessed.
