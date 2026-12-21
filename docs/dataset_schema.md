# CYBERSEV-AI — Dataset Schema & Structuring Specification

> **Document Status**: Complete & Verified  
> **Source**: National Vulnerability Database (NVD) API 2.0 JSON Schema & FIRST EPSS CSV Schema.

---

## 1. NVD API 2.0 Raw Schema Mapping

```json
{
  "cve": {
    "id": "CVE-2023-38606",
    "published": "2023-07-25T16:15:09.523",
    "lastModified": "2024-11-21T08:13:58.740",
    "vulnStatus": "Analyzed",
    "descriptions": [
      {
        "lang": "en",
        "value": "An improper state management issue was addressed with improved state handling..."
      }
    ],
    "metrics": {
      "cvssMetricV31": [
        {
          "source": "nvd@nist.gov",
          "type": "Primary",
          "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "attackVector": "LOCAL",
            "attackComplexity": "LOW",
            "privilegesRequired": "NONE",
            "userInteraction": "NONE",
            "scope": "CHANGED",
            "confidentialityImpact": "HIGH",
            "integrityImpact": "HIGH",
            "availabilityImpact": "HIGH",
            "baseScore": 9.3,
            "baseSeverity": "CRITICAL"
          },
          "exploitabilityScore": 2.5,
          "impactScore": 6.0
        }
      ]
    },
    "weaknesses": [
      {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "description": [
          {
            "lang": "en",
            "value": "CWE-269"
          }
        ]
      }
    ],
    "configurations": [
      {
        "nodes": [
          {
            "cpeMatch": [
              {
                "criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*"
              }
            ]
          }
        ]
      }
    ]
  }
}
```

---

## 2. Processed Tabular Schema (At $t=0$)

| Column Name | Data Type | Role in CYBERSEV-AI | Source Field in NVD 2.0 |
|---|---|---|---|
| `cve_id` | String (Primary Key) | Entity Identifier | `cve.id` |
| `year` | Integer | Temporal Partition Parameter | Extracted from `cve.published` |
| `published` | ISO Datetime | Temporal Audit Timestamp | `cve.published` |
| `cwe_id` | Categorical String | **Allowed ML Input Feature** | `cve.weaknesses[0].description[0].value` |
| `desc_text` | Text String | **Allowed ML Input Feature** | `cve.descriptions[lang=='en'].value` |
| `cpe_vendor` | Categorical Token | **Allowed ML Input Feature** | Extracted from `cve.configurations` |
| `cpe_product` | Categorical Token | **Allowed ML Input Feature** | Extracted from `cve.configurations` |
| `reference_count`| Integer | **Allowed ML Input Feature** | Length of `cve.references` array |
| `severity` | Categorical String | **PRIMARY TARGET VARIABLE** | `cve.metrics.cvssMetricV31[0].cvssData.baseSeverity` |
| `cvss_score` | Float (0.0 - 10.0) | Audit Benchmark Only | `cve.metrics.cvssMetricV31[0].cvssData.baseScore` |
| `cvss_source` | Categorical String | Ground-Truth Hierarchy Filter| `NVD_Primary_v31` vs `CNA_Secondary_v31` |
