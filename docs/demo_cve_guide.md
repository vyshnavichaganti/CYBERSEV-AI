# CYBERSEV-AI Demonstration CVE Reference Matrix

This reference guide provides safe, reproducible demonstration CVE inputs for Capstone presentation defense.

---

## Demonstration Scenarios

### Scenario 1: Critical HTTP Request Splitting (Immediate Action)
- **CVE ID**: `CVE-2023-25690`
- **Description**: `A vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code via an HTTP/2 proxy request splitting flaw.`
- **Vendor**: `apache`
- **Product**: `http_server`
- **Asset Criticality**: `Critical (0.90)`
- **Expected Decision Result**:
  - **AI Severity**: `CRITICAL` (Confidence ~89%)
  - **EPSS Probability**: `75.0%`
  - **CISA KEV Status**: `KEV LISTED`
  - **Contextual Risk Score**: `92.5 / 100` (Critical Risk Band)
  - **SSVC Priority**: `ACT`
  - **Recommended Action**: *"Emergency out-of-band fix within 24–48 hours."*

---

### Scenario 2: High Severity PAN-OS Command Injection (Scheduled Priority)
- **CVE ID**: `CVE-2024-3400`
- **Description**: `A command injection vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS software allows an unauthenticated attacker to execute arbitrary code with root privileges.`
- **Vendor**: `palo_alto`
- **Product**: `pan_os`
- **Asset Criticality**: `High (0.75)`
- **Expected Decision Result**:
  - **AI Severity**: `HIGH` (Confidence ~84%)
  - **EPSS Probability**: `68.0%`
  - **CISA KEV Status**: `KEV LISTED`
  - **Contextual Risk Score**: `81.2 / 100` (High Risk Band)
  - **SSVC Priority**: `ATTEND`
  - **Recommended Action**: *"Schedule patch deployment within standard window (7–14 days)."*

---

### Scenario 3: Container Environment Privilege Leak (Monitored Priority)
- **CVE ID**: `CVE-2024-21626`
- **Description**: `Process file descriptor leak in opencontainers runc allowing container environment escape and unauthorized host file access.`
- **Vendor**: `opencontainers`
- **Product**: `runc`
- **Asset Criticality**: `Medium (0.50)`
- **Expected Decision Result**:
  - **AI Severity**: `HIGH` (Confidence ~79%)
  - **EPSS Probability**: `42.0%`
  - **CISA KEV Status**: `Unlisted`
  - **Contextual Risk Score**: `74.0 / 100` (Medium/High Risk Band)
  - **SSVC Priority**: `ATTEND` / `TRACK*`
  - **Recommended Action**: *"Monitor threat feeds for active exploit escalation."*
