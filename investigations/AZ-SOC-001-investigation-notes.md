# AZ-SOC-001 — Initial Investigation Notes

## 1. Case Overview

- **Case ID:** AZ-SOC-001
- **Investigation type:** Azure identity and activity monitoring
- **Environment:** Simulated Microsoft Entra ID and Azure environment
- **Evidence sources:** Entra ID sign-in logs, Azure Activity Logs and synthetic identity inventory
- **Status:** Initial investigation — correlation and identity enrichment completed; validation outstanding
- **Evidence classification:** Synthetic data

## 2. Initial Observations

### 2.1 Entra ID Sign-in Activity

- Five failed sign-in attempts targeted five different accounts.
- All five failures originated from `198.51.100.24`.
- The failures occurred within a five-minute period.
- A successful sign-in for `m.jones` followed from the same IP address.

**Initial assessment:** The pattern is consistent with possible password spraying. The subsequent successful authentication increases concern but does not establish account compromise.

### 2.2 Azure Activity Logs

- `m.jones` successfully created a User Access Administrator role assignment at subscription scope.
- `m.jones` successfully created a Contributor role assignment on `Production-RG`.
- Both changes originated from `198.51.100.24`.
- `p.dube` unsuccessfully attempted to retrieve storage-account keys from `financebackup01`.

**Initial assessment:** The successful role changes require verification against approved administrative activity. The failed storage-key request is a separate event requiring investigation.

## 3. Sign-in and Activity Correlation

The investigation script correlated successful sign-in events with subsequent successful role-assignment operations.

Two role-assignment events were correlated with the successful sign-in for `m.jones`.

| Correlated event | Result |
|---|---|
| User Access Administrator assignment | Correlated |
| Contributor assignment | Correlated |

Both operations originated from the same source IP as the successful authentication.

The correlation establishes a temporal and source-IP relationship. It does not independently establish that the authentication caused the role assignments or that the activity was malicious.

## 4. Identity Inventory Enrichment

The investigation script enriched the two correlated role-assignment alerts using the synthetic identity inventory.

### 4.1 Recipient U010

- **Display name:** Temporary Operations Account
- **Inventory status:** Found
- **Account enabled:** True
- **Identity status:** Unverified
- **Owner:** Unknown
- **Department:** Unknown
- **Recorded existing roles:** None
- **Approval assessment:** Unknown — no matching recorded approval

### 4.2 Recipient SP001

- **Display name:** Automation Service Principal
- **Inventory status:** Found
- **Account enabled:** True
- **Identity status:** Unverified
- **Owner:** Unknown
- **Department:** Unknown
- **Recorded existing roles:** None
- **Approval assessment:** Unknown — no matching recorded approval

### 4.3 Enrichment Assessment

Both role-assignment recipients were successfully identified in the synthetic inventory.

However, ownership, business purpose, existing permissions and approval evidence remain incomplete.

The absence of a matching approval record is not proof that either assignment was unauthorised.

The initiating identity and the recipient identity must remain distinct during further investigation.

## 5. Confirmed Evidence

Within the simulated dataset, the following observations are confirmed:

1. Five failed authentication events from one IP address targeting five accounts.
2. One subsequent successful authentication for `m.jones` from that IP.
3. Two successful Azure role-assignment operations initiated by `m.jones`.
4. Both role assignments were correlated with the successful sign-in.
5. The two role-assignment recipients were found in the synthetic identity inventory.
6. Neither recipient had a matching recorded approval in the supplied inventory.
7. One failed storage-account key retrieval attempt was initiated by `p.dube`.

These are confirmed properties of the supplied synthetic evidence, not independently verified events in a production Azure environment.

## 6. Outstanding Investigation Questions

### Identity and Authentication

- Was `m.jones` authorised to perform the role assignments?
- Was the successful sign-in protected by MFA?
- Was the source IP associated with a legitimate user, VPN or untrusted network?
- Can the initiating identity be independently verified?
- What are the actual owners and business purposes of U010 and SP001?

### Privilege and Resource Activity

- Were the role assignments approved through a change-management process?
- Were the assigned permissions required for legitimate operations?
- Were additional resources accessed after the role assignments?
- Did the new permissions result in further activity?
- Were any additional role assignments or permission changes made?

### Storage Account Activity

- Why did `p.dube` attempt to retrieve storage-account keys?
- Was the request associated with an approved administrative task?
- Were there other successful or unsuccessful access attempts involving `financebackup01`?

## 7. Initial Risk Assessment

**Provisional severity: High**

The combination of repeated authentication failures, a subsequent successful sign-in and correlated privileged role assignments warrants further investigation.

The unidentified ownership and unverified status of the role-assignment recipients increase the need for validation.

This remains a provisional assessment. The available evidence does not establish account compromise, malicious intent or unauthorised privilege escalation.

## 8. Investigation Limitations

- All events and identity records are synthetic.
- IP addresses are reserved documentation addresses.
- No live Azure tenant was accessed.
- MFA details, device compliance, session tokens and resource access history are unavailable.
- The identity inventory does not contain verified ownership or approval records.
- No containment or remediation actions have been performed.
- No conclusion about actual compromise or unauthorised access can be made from this dataset alone.

## 9. Technical Validation

The Python investigation script currently supports:

- Sign-in log validation and processing.
- Password-spraying detection.
- Successful sign-in after preceding failures.
- Correlation of successful sign-ins with subsequent role assignments.
- Identity inventory enrichment.
- Exact role-and-scope approval matching.
- Duplicate principal ID validation.

**Automated test results:**

- Identity enrichment tests: 10 passed.
- Existing detection and correlation tests: 10 passed.
- Full project test suite: 20 passed.

The tests validate the implemented logic against the supplied synthetic test cases. They do not establish the accuracy of a real-world production detection environment.

## 10. Current Investigation Status

The initial detection, correlation and identity-enrichment stages are complete.

The case remains open pending further validation of identity ownership, administrative authorisation, authentication context and subsequent resource activity.

No incident closure or remediation decision is justified at this stage.