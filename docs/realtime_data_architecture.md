# CYBERSEV-AI Real-Time Threat Intelligence & Fallback Architecture

## 1. Architecture Flow
```text
Live CVE Input / Advisory Query
               │
               ▼
   Real-Time Data Fetcher Service
               │
       ┌───────┴───────┐
       ▼               ▼
 Live Feed API?   API Down / Offline?
 (NVD / EPSS / KEV)      │
       │                 ▼
       │        Static Cache Fallback
       │                 │
       └───────┬─────────┘
               ▼
 Normalized Threat Intelligence Payload
 (With Source Timestamps & Freshness Banner)
```

## 2. Real-Time Feeds Integrated
1. **FIRST EPSS Service**: 30-day empirical probability of active exploitation in the wild (0.0%–100.0%).
2. **CISA Known Exploited Vulnerabilities (KEV)**: Catalog lookup for confirmed active exploitation.
3. **NVD / CVE API**: Advisory metadata, publication date, vendor, and product CPE details.

## 3. Resilient Offline Fallback Policy
If external APIs (NVD, EPSS, CISA) are unreachable or rate-limited:
- System seamlessly falls back to stored static intelligence feeds.
- Displays warning badge: `"Live intelligence unavailable — using cached/local data."`
- The core ML model analysis operates uninterrupted.
- System never crashes due to external API failures.
