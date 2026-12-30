# MITRE ATT&CK Mapping — AZ-SOC-001

## 1. Overview

This document maps observed and suspected behaviours from investigation AZ-SOC-001 to the MITRE ATT&CK Enterprise framework.

The purpose is to demonstrate how security investigation findings can be associated with recognized adversary techniques while maintaining a clear distinction between observed activity, analytical hypotheses, and confirmed malicious behaviour.

**Investigation:** AZ-SOC-001
**Framework:** MITRE ATT&CK Enterprise
**Environment:** Microsoft Entra ID / Azure
**Evidence:** Synthetic authentication and Azure Activity Logs

## 2. Technique Mapping

### T1110.003 — Password Spraying

**Tactic:** Credential Access
**Technique:** Brute Force
**Sub-technique:** Password Spraying

**Observed evidence:**
- Five distinct user accounts experienced failed authentication attempts.
- The attempts originated from `198.51.100.24`.
- The activity occurred within the observed 10-minute detection window.

**Assessment:**

The activity is consistent with a password-spraying pattern because multiple accounts experienced authentication failures from a common source.

However, the logs do not establish that the same password was attempted against every account. The technique is therefore classified as suspected rather than confirmed.

**Detection status:** Suspected
**Confidence:** Moderate

Official reference: https://attack.mitre.org/techniques/T1110/003/

### T1098.003 — Additional Cloud Roles

**Tactic:** Persistence
**Technique:** Account Manipulation
**Sub-technique:** Additional Cloud Roles

**Observed evidence:**
- A successful User Access Administrator role assignment was recorded at subscription scope.
- A successful Contributor role assignment was recorded at Production-RG scope.
- Both operations were initiated by `m.jones`.
- The operations followed the successful sign-in identified in the investigation.

**Assessment:**

The role assignments represent cloud privilege changes relevant to the Additional Cloud Roles technique.

However, the available evidence does not establish that the assignments were performed by an adversary or for persistence purposes.

The approval status remains unknown because no matching approval records were available in the synthetic identity inventory.

**Detection status:** Observed behaviour; adversarial intent unconfirmed
**Confidence:** High for the recorded role changes; undetermined for malicious intent

Official reference: https://attack.mitre.org/techniques/T1098/003/

### T1078.004 — Cloud Accounts

**Tactic:** Initial Access, Persistence, Privilege Escalation, Defense Evasion
**Technique:** Valid Accounts
**Sub-technique:** Cloud Accounts

**Observed evidence:**
- A successful sign-in was recorded for `m.jones`.
- The successful authentication originated from the same IP address associated with the preceding failed authentication attempts.

**Assessment:**

The successful authentication provides context for investigating possible use of valid cloud credentials.

However, a successful sign-in alone does not demonstrate adversarial use of a legitimate account.

Additional evidence, such as MFA results, device details, authentication risk, and user confirmation, would be required.

**Detection status:** Hypothesis requiring further validation
**Confidence:** Low

Official reference: https://attack.mitre.org/techniques/T1078/004/

## 3. Activity Not Yet Mapped

### Failed Storage Account Key Listing

**Observed operation:**

`Microsoft.Storage/storageAccounts/listKeys/action`

**Initiating identity:** `p.dube`
**Target:** `financebackup01`
**Result:** Failed

The available evidence records a failed attempt to list storage account keys.

The event does not establish that credentials or storage keys were obtained, or that data was accessed.

No ATT&CK technique is assigned at this stage because the available context is insufficient to support a reliable classification.

Further investigation should examine surrounding storage operations, identity permissions, and relevant audit records.

## 4. MITRE ATT&CK Summary

| Technique ID | Technique | Evidence classification |
|---|---|---|
| T1110.003 | Password Spraying | Suspected |
| T1098.003 | Additional Cloud Roles | Observed behaviour; intent unconfirmed |
| T1078.004 | Cloud Accounts | Hypothesis requiring validation |

## 5. Detection and Investigation Opportunities

The mapped behaviours suggest the following defensive monitoring opportunities:

| Behaviour | Recommended monitoring |
|---|---|
| Password spraying | Monitor authentication failures across multiple accounts from common source IPs. |
| Cloud role changes | Alert on sensitive Azure role assignments and validate the recipient, scope, initiator, and approval. |
| Suspicious cloud authentication | Correlate successful sign-ins with preceding failures, device context, MFA results, and subsequent activity. |
| Storage key operations | Monitor storage account key-listing operations and investigate unusual or unauthorized attempts. |

## 6. Investigation Limitations

This mapping is based exclusively on synthetic records.

The mapping identifies behavioural similarities to ATT&CK techniques. It does not establish that an adversary was present or that the environment was compromised.

A technique may be relevant to an observed event without proving the associated adversary tactic or objective.

Technique classifications should be updated when additional evidence becomes available.

## 7. Conclusion

AZ-SOC-001 demonstrates how authentication anomalies and cloud privilege changes can be mapped to MITRE ATT&CK for structured threat analysis.

The investigation identifies suspected password-spraying behaviour, observed cloud role assignments, and a possible valid-account concern requiring further validation.

The case remains open.

**Final classification:** Suspicious activity requiring further investigation; no confirmed compromise.
