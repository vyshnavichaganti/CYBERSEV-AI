"""Idempotent, organization-scoped demonstration data seeder and cleanup service.

Creates and populates ONLY `CYBERSEV Demo Organization` (`org-cybersev-demo`) using real
Trivy/Grype parsers, CycloneDX/SPDX SBOM pipelines, NVD/EPSS/KEV enrichment, frozen ML
inference, remediation lifecycle state transitions, reporting, and HMAC-SHA512 audit flows.

No hardcoded passwords, API keys, or default secrets are stored in this module.
"""
import asyncio
import hashlib
import json
import os
import re
import shutil
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, hash_password
from backend.app.db.models import (
    AssetRecord,
    AuditCertificateRecord,
    AuditLogRecord,
    FindingRecord,
    GeneratedReportRecord,
    IngestionJobRecord,
    NotificationRecord,
    OrganizationRecord,
    RemediationActivityRecord,
    RemediationAssignmentRecord,
    RemediationCommentRecord,
    RemediationEvidenceRecord,
    ReportScheduleRecord,
    RiskAcceptanceRequestRecord,
    RiskEvaluationRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
    SLAHistoryRecord,
    SLAPolicyRecord,
    UserRecord,
    VerificationRecord,
    VulnerabilityAssetMapping,
)
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.schemas.analyze import AnalyzeRequest
from backend.app.services import analytics_service, reporting_service, upload_security
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import object_storage
from backend.app.services.ingestion_service import (
    execute_sbom_ingestion_job,
    execute_scan_ingestion_job,
)
from backend.app.services.remediation_service import (
    add_remediation_comment,
    assign_or_reassign_finding,
    create_risk_acceptance_request,
    decide_risk_acceptance_request,
    submit_remediation_evidence,
    transition_finding_lifecycle,
    verify_finding_remediation,
)
from src.ingestion.grype_parser import parse_grype_report
from src.ingestion.sbom_parser import parse_sbom_document
from src.ingestion.trivy_parser import parse_trivy_report
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.threat_intelligence.nvd_client import NVDClient, get_nvd_client

DEMO_ORG_ID = "org-cybersev-demo"
DEMO_ORG_NAME = "CYBERSEV Demo Organization"
DEMO_ORG_SLUG = "cybersev-demo"

DEMO_CVE_IDS: List[str] = [
    "CVE-2023-25690",
    "CVE-2023-44487",
    "CVE-2021-44228",
    "CVE-2023-34362",
    "CVE-2024-3400",
    "CVE-2024-21626",
    "CVE-2024-1086",
    "CVE-2024-3094",
    "CVE-2024-11846",
    "CVE-2024-11357",
    "CVE-2022-21247",
    "CVE-2024-20910",
]

DEMO_ANALYSES: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2023-34362",
        "asset_id": "STORAGE-01",
        "cpe_vendor": "progress",
        "cpe_product": "moveit_transfer",
        "description": "In Progress MOVEit Transfer before 2021.0.6, 2021.1.4, 2022.0.4, 2022.1.5, and 2023.0.1, a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to MOVEit Transfer's database.",
        "cwe_id": "CWE-89",
    },
    {
        "cve_id": "CVE-2021-44228",
        "asset_id": "PROD-API-01",
        "cpe_vendor": "apache",
        "cpe_product": "log4j2",
        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints allowing remote code execution.",
        "cwe_id": "CWE-502",
    },
    {
        "cve_id": "CVE-2024-11846",
        "asset_id": "MONITOR-01",
        "cpe_vendor": "unknown_vendor",
        "cpe_product": "unknown_product",
        "description": "The web portal does not sanitise and escape a parameter before outputting it back in the page, leading to a Reflected Cross-Site Scripting which could be used against high privilege users such as admin.",
        "cwe_id": "CWE-79",
    },
    {
        "cve_id": "CVE-2022-21247",
        "asset_id": "PROD-DB-01",
        "cpe_vendor": "oracle",
        "cpe_product": "database_server",
        "description": "Vulnerability in the Core RDBMS component of Oracle Database Server. Supported versions that are affected are 12.2.0.1 and 19c. Difficult to exploit vulnerability allows high privileged attacker to obtain unauthorized read access.",
        "cwe_id": "CWE-200",
    },
]

DEMO_REPORT_SPECS: List[Tuple[str, str]] = [
    ("EXECUTIVE_SECURITY_POSTURE", "PDF"),
    ("VULNERABILITY_ASSESSMENT", "CSV"),
    ("REMEDIATION_SLA_PERFORMANCE", "JSON"),
]

DEMO_SCHEDULE_SPEC: Dict[str, Any] = {
    "name": "[DEMO DATA] Weekly Executive Security Posture",
    "report_type": "EXECUTIVE_SECURITY_POSTURE",
    "export_format": "PDF",
    "frequency": "WEEKLY",
    "is_enabled": True,
}

# 8 realistic synthetic enterprise assets using RFC 5737 TEST-NET-1 (192.0.2.0/24)
# and RFC 1918 private documentation ranges (10.240.0.0/16).
DEMO_ASSETS: List[Dict[str, Any]] = [
    {
        "asset_id": "PROD-WEB-01",
        "asset_name": "Public Edge Web & Ingress Server",
        "asset_type": "Web Server",
        "environment": "Production",
        "business_criticality": "Critical",
        "criticality": 0.95,
        "internet_facing": True,
        "contains_sensitive_data": False,
        "hostname": "prod-web-01.demo.internal",
        "ip_address": "192.0.2.10",
        "operating_system": "Debian 12 (Bookworm)",
        "operating_environment": "Debian 12 / Kubernetes Ingress",
        "affected_software": "apache2 2.4.55-1, nghttp2 1.55.1, openssl 3.0.13",
        "owner": "Edge Infrastructure Lead",
        "owner_team": "Edge Infrastructure & SRE",
        "business_unit": "Digital Channels",
        "location": "us-east-demo-1a",
        "description": "[DEMO DATA] Public edge HTTP/2 reverse proxy and ingress tier.",
        "tags": ["demo-data", "edge", "pci-dmz", "tier-0"],
        "patch_available": True,
    },
    {
        "asset_id": "PROD-API-01",
        "asset_name": "Core Enterprise API Server",
        "asset_type": "Application Server",
        "environment": "Production",
        "business_criticality": "Critical",
        "criticality": 0.92,
        "internet_facing": True,
        "contains_sensitive_data": True,
        "hostname": "prod-api-01.demo.internal",
        "ip_address": "192.0.2.20",
        "operating_system": "Ubuntu 22.04 LTS",
        "operating_environment": "Ubuntu 22.04 LTS / JVM 17",
        "affected_software": "log4j-core 2.14.1, spring-boot-starter-web 3.2.0, requests 2.32.3",
        "owner": "Platform API Owner",
        "owner_team": "Core Platform Engineering",
        "business_unit": "Enterprise Services",
        "location": "us-east-demo-1b",
        "description": "[DEMO DATA] External customer and partner JSON REST gateway.",
        "tags": ["demo-data", "api", "pii-processing", "tier-0"],
        "patch_available": True,
    },
    {
        "asset_id": "PROD-DB-01",
        "asset_name": "Production Financial Records Database",
        "asset_type": "Database",
        "environment": "Production",
        "business_criticality": "Critical",
        "criticality": 0.94,
        "internet_facing": False,
        "contains_sensitive_data": True,
        "hostname": "prod-db-01.demo.internal",
        "ip_address": "10.240.10.15",
        "operating_system": "Red Hat Enterprise Linux 9.3",
        "operating_environment": "RHEL 9 / Oracle Database 19c",
        "affected_software": "database_server 19c, audit_vault_and_database_firewall 20.5",
        "owner": "Principal DBA",
        "owner_team": "Database Reliability Engineering",
        "business_unit": "Finance & Core Ledger",
        "location": "us-east-demo-1c",
        "description": "[DEMO DATA] Segmented internal RDBMS and database audit firewall.",
        "tags": ["demo-data", "database", "restricted-pii"],
        "patch_available": True,
    },
    {
        "asset_id": "CLOUD-APP-01",
        "asset_name": "Cloud Microservices Container Workload",
        "asset_type": "Cloud Workload",
        "environment": "Production",
        "business_criticality": "High",
        "criticality": 0.82,
        "internet_facing": True,
        "contains_sensitive_data": True,
        "hostname": "cloud-app-01.demo.internal",
        "ip_address": "10.240.20.30",
        "operating_system": "Alpine Linux 3.19",
        "operating_environment": "Managed Kubernetes Node / runc 1.1.11",
        "affected_software": "runc 1.1.11, linux-image 6.1.70, openssl 3.0.13",
        "owner": "Cloud Runtime Lead",
        "owner_team": "Cloud Security & Platform",
        "business_unit": "SaaS Applications",
        "location": "us-west-demo-2a",
        "description": "[DEMO DATA] Containerized multi-service Kubernetes worker workload.",
        "tags": ["demo-data", "kubernetes", "container-runtime"],
        "patch_available": True,
    },
    {
        "asset_id": "DEV-BUILD-01",
        "asset_name": "CI/CD Development Build Server",
        "asset_type": "Development System",
        "environment": "Development",
        "business_criticality": "Low",
        "criticality": 0.25,
        "internet_facing": False,
        "contains_sensitive_data": False,
        "hostname": "dev-build-01.demo.internal",
        "ip_address": "10.240.90.40",
        "operating_system": "Debian Testing / Build Runner",
        "operating_environment": "Debian CI Runner",
        "affected_software": "xz-utils 5.6.0, gcc 13.2",
        "owner": "DevOps Automation Lead",
        "owner_team": "Developer Productivity",
        "business_unit": "Engineering Tooling",
        "location": "us-west-demo-2b",
        "description": "[DEMO DATA] Isolated non-production build runner (demonstrates verified xz-utils remediation).",
        "tags": ["demo-data", "ci-cd", "non-prod"],
        "patch_available": True,
    },
    {
        "asset_id": "AUTH-SRV-01",
        "asset_name": "Enterprise Identity & VPN Gateway",
        "asset_type": "Network device",
        "environment": "Production",
        "business_criticality": "Critical",
        "criticality": 0.96,
        "internet_facing": True,
        "contains_sensitive_data": True,
        "hostname": "auth-srv-01.demo.internal",
        "ip_address": "192.0.2.5",
        "operating_system": "PAN-OS 11.1",
        "operating_environment": "PAN-OS / GlobalProtect Appliance",
        "affected_software": "pan-os 11.1.0, openssh 9.6",
        "owner": "IAM & Perimeter Lead",
        "owner_team": "Identity & Network Security",
        "business_unit": "Corporate Security",
        "location": "us-east-demo-1a",
        "description": "[DEMO DATA] Perimeter VPN & SSO authentication appliance.",
        "tags": ["demo-data", "iam", "vpn-edge", "tier-0"],
        "patch_available": True,
    },
    {
        "asset_id": "STORAGE-01",
        "asset_name": "Managed File Transfer & Storage Node",
        "asset_type": "Server",
        "environment": "Production",
        "business_criticality": "High",
        "criticality": 0.85,
        "internet_facing": True,
        "contains_sensitive_data": True,
        "hostname": "storage-01.demo.internal",
        "ip_address": "192.0.2.50",
        "operating_system": "Windows Server 2022",
        "operating_environment": "Windows Server 2022 / IIS",
        "affected_software": "moveit_transfer 2022.0.3",
        "owner": "Enterprise Storage Admin",
        "owner_team": "Enterprise Data Operations",
        "business_unit": "Partner Integration",
        "location": "us-east-demo-1b",
        "description": "[DEMO DATA] Partner managed file transfer & encrypted object repository.",
        "tags": ["demo-data", "mft", "external-transfer"],
        "patch_available": True,
    },
    {
        "asset_id": "MONITOR-01",
        "asset_name": "Internal Observability & Telemetry Server",
        "asset_type": "Application Server",
        "environment": "Staging",
        "business_criticality": "Medium",
        "criticality": 0.50,
        "internet_facing": False,
        "contains_sensitive_data": False,
        "hostname": "monitor-01.demo.internal",
        "ip_address": "10.240.40.18",
        "operating_system": "Ubuntu 22.04 LTS",
        "operating_environment": "Ubuntu 22.04 LTS / Web Console",
        "affected_software": "goodlayers-core 2.0.9, web-portal-ui 1.4.2",
        "owner": "Monitoring Engineering",
        "owner_team": "Site Reliability Engineering",
        "business_unit": "Platform Operations",
        "location": "us-west-demo-2a",
        "description": "[DEMO DATA] Staging observability console & portal plugin host.",
        "tags": ["demo-data", "observability", "staging"],
        "patch_available": True,
    },
]


def _build_demo_scan_documents() -> List[Dict[str, Any]]:
    """Returns realistic Trivy and Grype JSON payloads grounded in real verified CVEs."""
    return [
        # 1. Trivy on PROD-WEB-01 (CVE-2023-25690 + CVE-2023-44487)
        {
            "filename": "demo-trivy-prod-web.json",
            "scanner": "Trivy",
            "asset_id": "PROD-WEB-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "prod-web-01.demo.internal",
                "ArtifactType": "filesystem",
                "CreatedAt": "2026-12-26T10:00:00Z",
                "Results": [
                    {
                        "Target": "prod-web-01.demo.internal (debian 12)",
                        "Class": "os-pkgs",
                        "Type": "debian",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2023-25690",
                                "PkgName": "apache2",
                                "InstalledVersion": "2.4.55-1",
                                "FixedVersion": "2.4.56-1",
                                "Severity": "CRITICAL",
                                "Title": "Apache HTTP Server mod_proxy HTTP request smuggling",
                                "Description": "Some mod_proxy configurations on Apache HTTP Server versions 2.4.0 through 2.4.55 allow a HTTP Request Smuggling attack.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 9.8,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-444"],
                            },
                            {
                                "VulnerabilityID": "CVE-2023-44487",
                                "PkgName": "nghttp2",
                                "InstalledVersion": "1.55.1",
                                "FixedVersion": "1.57.0",
                                "Severity": "HIGH",
                                "Title": "HTTP/2 Rapid Reset Denial of Service",
                                "Description": "The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 7.5,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-400"],
                            },
                        ],
                    }
                ],
            },
        },
        # 2. Grype on PROD-WEB-01 (overlap CVE-2023-25690 proves cross-scanner deduplication)
        {
            "filename": "demo-grype-prod-web.json",
            "scanner": "Grype",
            "asset_id": "PROD-WEB-01",
            "payload": {
                "source": {"type": "directory", "target": {"userInput": "prod-web-01.demo.internal"}},
                "descriptor": {"name": "grype", "version": "0.74.0", "timestamp": "2026-12-26T10:15:00Z"},
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2023-25690",
                            "severity": "Critical",
                            "description": "Some mod_proxy configurations on Apache HTTP Server versions 2.4.0 through 2.4.55 allow a HTTP Request Smuggling attack.",
                            "fix": {"versions": ["2.4.56-1"], "state": "fixed"},
                            "cvss": [
                                {
                                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "metrics": {"baseScore": 9.8},
                                }
                            ],
                            "cwes": [{"cwe": "CWE-444"}],
                        },
                        "artifact": {
                            "name": "apache2",
                            "version": "2.4.55-1",
                            "type": "deb",
                            "purl": "pkg:deb/debian/apache2@2.4.55-1",
                            "cpes": [{"cpe": "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*"}],
                        },
                    }
                ],
            },
        },
        # 3. Trivy on PROD-API-01 (CVE-2021-44228 Log4j2)
        {
            "filename": "demo-trivy-prod-api.json",
            "scanner": "Trivy",
            "asset_id": "PROD-API-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "prod-api-01.demo.internal",
                "ArtifactType": "filesystem",
                "CreatedAt": "2026-12-26T10:20:00Z",
                "Results": [
                    {
                        "Target": "pom.xml",
                        "Class": "lang-pkgs",
                        "Type": "pom",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2021-44228",
                                "PkgName": "log4j-core",
                                "InstalledVersion": "2.14.1",
                                "FixedVersion": "2.17.1",
                                "Severity": "CRITICAL",
                                "Title": "Apache Log4j2 JNDI Remote Code Execution",
                                "Description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints allowing remote code execution.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 10.0,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-502"],
                            }
                        ],
                    }
                ],
            },
        },
        # 4. Grype on STORAGE-01 (CVE-2023-34362 MOVEit Transfer SQLi -> ML CRITICAL)
        {
            "filename": "demo-grype-storage.json",
            "scanner": "Grype",
            "asset_id": "STORAGE-01",
            "payload": {
                "source": {"type": "directory", "target": {"userInput": "storage-01.demo.internal"}},
                "descriptor": {"name": "grype", "version": "0.74.0", "timestamp": "2026-12-26T10:25:00Z"},
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2023-34362",
                            "severity": "Critical",
                            "description": "In Progress MOVEit Transfer before 2023.0.1, a SQL injection vulnerability allows unauthenticated attackers to access and execute statements against the database.",
                            "fix": {"versions": ["2023.0.1"], "state": "fixed"},
                            "cvss": [
                                {
                                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "metrics": {"baseScore": 9.8},
                                }
                            ],
                            "cwes": [{"cwe": "CWE-89"}],
                        },
                        "artifact": {
                            "name": "moveit-transfer",
                            "version": "2022.0.3",
                            "type": "dotnet",
                            "cpes": [{"cpe": "cpe:2.3:a:progress:moveit_transfer:2022.0.3:*:*:*:*:*:*:*"}],
                        },
                    }
                ],
            },
        },
        # 5. Trivy on AUTH-SRV-01 (CVE-2024-3400 PAN-OS GlobalProtect)
        {
            "filename": "demo-trivy-auth-srv.json",
            "scanner": "Trivy",
            "asset_id": "AUTH-SRV-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "auth-srv-01.demo.internal",
                "ArtifactType": "filesystem",
                "CreatedAt": "2026-12-26T10:30:00Z",
                "Results": [
                    {
                        "Target": "panos-inventory",
                        "Class": "os-pkgs",
                        "Type": "panos",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-3400",
                                "PkgName": "pan-os",
                                "InstalledVersion": "11.1.0",
                                "FixedVersion": "11.1.2-h3",
                                "Severity": "CRITICAL",
                                "Title": "PAN-OS GlobalProtect Command Injection",
                                "Description": "A command injection vulnerability as a result of arbitrary file creation in Palo Alto Networks PAN-OS GlobalProtect enables unauthenticated remote root execution.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 10.0,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-77"],
                            }
                        ],
                    }
                ],
            },
        },
        # 6. Trivy & Grype on CLOUD-APP-01 (CVE-2024-21626 runc + CVE-2024-1086 kernel)
        {
            "filename": "demo-trivy-cloud-app.json",
            "scanner": "Trivy",
            "asset_id": "CLOUD-APP-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "cloud-app-01.demo.internal",
                "ArtifactType": "container_image",
                "CreatedAt": "2026-12-26T10:35:00Z",
                "Results": [
                    {
                        "Target": "cloud-app-01 (alpine 3.19)",
                        "Class": "os-pkgs",
                        "Type": "alpine",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-21626",
                                "PkgName": "runc",
                                "InstalledVersion": "1.1.11",
                                "FixedVersion": "1.1.12",
                                "Severity": "HIGH",
                                "Title": "runc container escape via leaked file descriptor",
                                "Description": "In runc 1.1.11 and earlier, an internal file descriptor leak enables container breakout to the host filesystem.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 8.6,
                                        "V3Vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-403"],
                            }
                        ],
                    }
                ],
            },
        },
        {
            "filename": "demo-grype-cloud-app.json",
            "scanner": "Grype",
            "asset_id": "CLOUD-APP-01",
            "payload": {
                "source": {"type": "image", "target": {"userInput": "cloud-app-01.demo.internal"}},
                "descriptor": {"name": "grype", "version": "0.74.0", "timestamp": "2026-12-26T10:40:00Z"},
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2024-1086",
                            "severity": "High",
                            "description": "A use-after-free vulnerability in the Linux kernel netfilter nf_tables component can be exploited for local privilege escalation.",
                            "fix": {"versions": ["6.1.76"], "state": "fixed"},
                            "cvss": [
                                {
                                    "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                    "metrics": {"baseScore": 7.8},
                                }
                            ],
                            "cwes": [{"cwe": "CWE-416"}],
                        },
                        "artifact": {
                            "name": "linux-image",
                            "version": "6.1.70",
                            "type": "deb",
                            "cpes": [{"cpe": "cpe:2.3:o:linux:linux_kernel:6.1.70:*:*:*:*:*:*:*"}],
                        },
                    }
                ],
            },
        },
        # 7. Trivy on DEV-BUILD-01 (initial detection of CVE-2024-3094 xz-utils 5.6.0)
        {
            "filename": "demo-trivy-dev-build-initial.json",
            "scanner": "Trivy",
            "asset_id": "DEV-BUILD-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "dev-build-01.demo.internal",
                "ArtifactType": "filesystem",
                "CreatedAt": "2026-12-26T09:00:00Z",
                "Results": [
                    {
                        "Target": "dev-build-01.demo.internal (debian)",
                        "Class": "os-pkgs",
                        "Type": "debian",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-3094",
                                "PkgName": "xz-utils",
                                "InstalledVersion": "5.6.0",
                                "FixedVersion": "5.6.1",
                                "Severity": "CRITICAL",
                                "Title": "Malicious backdoor in xz / liblzma",
                                "Description": "Malicious code was discovered in upstream tarballs of xz starting with version 5.6.0 compromising liblzma.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 10.0,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                    }
                                },
                                "CweIDs": ["CWE-506"],
                            }
                        ],
                    }
                ],
            },
        },
        # 8. Trivy on MONITOR-01 (MEDIUM CVEs predicting ML MEDIUM: CVE-2024-11846 & CVE-2024-11357)
        {
            "filename": "demo-trivy-monitor.json",
            "scanner": "Trivy",
            "asset_id": "MONITOR-01",
            "payload": {
                "SchemaVersion": 2,
                "ArtifactName": "monitor-01.demo.internal",
                "ArtifactType": "filesystem",
                "CreatedAt": "2026-12-26T10:45:00Z",
                "Results": [
                    {
                        "Target": "monitor-01.demo.internal (ubuntu)",
                        "Class": "lang-pkgs",
                        "Type": "npm",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-11846",
                                "PkgName": "web-portal-ui",
                                "InstalledVersion": "1.4.2",
                                "FixedVersion": "1.4.5",
                                "Severity": "MEDIUM",
                                "Title": "Reflected Cross-Site Scripting in Web Portal",
                                "Description": "The web portal does not sanitise and escape a parameter before outputting it back in the page, leading to Reflected Cross-Site Scripting against high privilege users.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 6.1,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                    }
                                },
                                "CweIDs": ["CWE-79"],
                            },
                            {
                                "VulnerabilityID": "CVE-2024-11357",
                                "PkgName": "goodlayers-core",
                                "InstalledVersion": "2.0.9",
                                "FixedVersion": "2.0.10",
                                "Severity": "MEDIUM",
                                "Title": "Stored Cross-Site Scripting in Dashboard Settings",
                                "Description": "The goodlayers-core plugin before 2.0.10 does not sanitise and escape settings allowing contributor users to perform Stored Cross-Site Scripting.",
                                "CVSS": {
                                    "nvd": {
                                        "V3Score": 5.9,
                                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
                                    }
                                },
                                "CweIDs": ["CWE-79"],
                            },
                        ],
                    }
                ],
            },
        },
        # 9. Grype on PROD-DB-01 (LOW CVEs with authentic Oracle CPEs predicting ML LOW: CVE-2022-21247 & CVE-2024-20910)
        {
            "filename": "demo-grype-prod-db.json",
            "scanner": "Grype",
            "asset_id": "PROD-DB-01",
            "payload": {
                "source": {"type": "directory", "target": {"userInput": "prod-db-01.demo.internal"}},
                "descriptor": {"name": "grype", "version": "0.74.0", "timestamp": "2026-12-26T10:50:00Z"},
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2022-21247",
                            "severity": "Low",
                            "description": "Vulnerability in the Core RDBMS component of Oracle Database Server. Supported versions affected are 12.2.0.1 and 19c. Difficult to exploit vulnerability allows high privileged attacker to obtain unauthorized read access.",
                            "fix": {"versions": ["19.15"], "state": "fixed"},
                            "cvss": [
                                {
                                    "vector": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N",
                                    "metrics": {"baseScore": 2.2},
                                }
                            ],
                        },
                        "artifact": {
                            "name": "oracle-database-server",
                            "version": "19c",
                            "type": "rpm",
                            "cpes": [{"cpe": "cpe:2.3:a:oracle:database_server:19c:*:*:*:*:*:*:*"}],
                        },
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2024-20910",
                            "severity": "Low",
                            "description": "Vulnerability in Oracle Audit Vault and Database Firewall (component: Firewall). Supported versions affected are 20.1-20.9.",
                            "fix": {"versions": ["20.10"], "state": "fixed"},
                            "cvss": [
                                {
                                    "vector": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:L/I:N/A:N",
                                    "metrics": {"baseScore": 3.0},
                                }
                            ],
                            "cwes": [{"cwe": "CWE-200"}],
                        },
                        "artifact": {
                            "name": "oracle-audit-vault",
                            "version": "20.5",
                            "type": "rpm",
                            "cpes": [{"cpe": "cpe:2.3:a:oracle:audit_vault_and_database_firewall:20.5:*:*:*:*:*:*:*"}],
                        },
                    },
                ],
            },
        },
    ]


def _build_demo_remediation_verify_scan() -> Dict[str, Any]:
    """Follow-up Trivy scan on DEV-BUILD-01 showing xz-utils patched to 5.6.1 (used for automated verification)."""
    return {
        "filename": "demo-trivy-dev-build-verify.json",
        "scanner": "Trivy",
        "asset_id": "DEV-BUILD-01",
        "payload": {
            "SchemaVersion": 2,
            "ArtifactName": "dev-build-01.demo.internal",
            "ArtifactType": "filesystem",
            "CreatedAt": "2026-12-27T09:00:00Z",
            "Results": [
                {
                    "Target": "dev-build-01.demo.internal (debian)",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Packages": [
                        {
                            "Name": "xz-utils",
                            "Version": "5.6.1",
                        }
                    ],
                    "Vulnerabilities": [],
                }
            ],
        },
    }


def _build_demo_sbom_documents() -> List[Dict[str, Any]]:
    """Returns specification-compliant CycloneDX 1.5 and SPDX 2.3 SBOM fixtures."""
    return [
        {
            "filename": "demo-cyclonedx-prod-api.json",
            "sbom_format": "CycloneDX",
            "asset_id": "PROD-API-01",
            "payload": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
                "version": 1,
                "metadata": {
                    "timestamp": "2026-12-26T11:00:00Z",
                    "component": {
                        "bom-ref": "pkg:maven/com.cybersev.demo/enterprise-api@2.4.0",
                        "type": "application",
                        "name": "prod-api-01.demo.internal",
                        "version": "2.4.0",
                    },
                },
                "components": [
                    {
                        "bom-ref": "comp-log4j-core",
                        "type": "library",
                        "name": "log4j-core",
                        "version": "2.14.1",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                        "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                        "supplier": {"name": "Apache Software Foundation"},
                    },
                    {
                        "bom-ref": "comp-spring-web",
                        "type": "library",
                        "name": "spring-boot-starter-web",
                        "version": "3.2.0",
                        "purl": "pkg:maven/org.springframework.boot/spring-boot-starter-web@3.2.0",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                        "supplier": {"name": "VMware Spring"},
                    },
                    {
                        "bom-ref": "comp-requests",
                        "type": "library",
                        "name": "requests",
                        "version": "2.32.3",
                        "purl": "pkg:pypi/requests@2.32.3",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                        "supplier": {"name": "Python Software Foundation"},
                    },
                    {
                        "bom-ref": "comp-internal-demo",
                        "type": "library",
                        "name": "demo-internal-telemetry-sdk",
                        "version": "1.0.0",
                        "supplier": {"name": "CYBERSEV Demo Engineering"},
                    },
                ],
                "dependencies": [
                    {
                        "ref": "pkg:maven/com.cybersev.demo/enterprise-api@2.4.0",
                        "dependsOn": ["comp-log4j-core", "comp-spring-web", "comp-requests", "comp-internal-demo"],
                    },
                    {"ref": "comp-spring-web", "dependsOn": ["comp-log4j-core"]},
                ],
            },
        },
        {
            "filename": "demo-spdx-cloud-app.json",
            "sbom_format": "SPDX",
            "asset_id": "CLOUD-APP-01",
            "payload": {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": "cloud-app-01.demo.internal",
                "creationInfo": {"created": "2026-12-26T11:15:00Z", "creators": ["Tool: syft-demo-1.0"]},
                "packages": [
                    {
                        "SPDXID": "SPDXRef-runc",
                        "name": "runc",
                        "versionInfo": "1.1.11",
                        "licenseConcluded": "Apache-2.0",
                        "externalRefs": [
                            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:golang/github.com/opencontainers/runc@1.1.11"},
                            {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:opencontainers:runc:1.1.11:*:*:*:*:*:*:*"},
                        ],
                    },
                    {
                        "SPDXID": "SPDXRef-openssl",
                        "name": "openssl",
                        "versionInfo": "3.0.13",
                        "licenseConcluded": "Apache-2.0",
                        "externalRefs": [
                            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:apk/alpine/openssl@3.0.13"}
                        ],
                    },
                    {
                        "SPDXID": "SPDXRef-prom",
                        "name": "prometheus-client",
                        "versionInfo": "0.20.0",
                        "licenseConcluded": "Apache-2.0",
                        "externalRefs": [
                            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/prometheus-client@0.20.0"}
                        ],
                    },
                ],
                "relationships": [
                    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-runc"},
                    {"spdxElementId": "SPDXRef-runc", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-openssl"},
                ],
            },
        },
    ]


def _tag_demo_fixture_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Ensures every synthetic scan/SBOM JSON payload contains explicit in-file demo markers."""
    payload = doc.get("payload")
    if not isinstance(payload, dict):
        return doc
    if "Results" in payload:
        meta = dict(payload.get("Metadata") or {})
        meta.setdefault("cybersev_demo_fixture", True)
        meta.setdefault("note", "[DEMO DATA] Synthetic Trivy JSON demonstration fixture.")
        payload["Metadata"] = meta
    elif "matches" in payload:
        desc = dict(payload.get("descriptor") or {})
        desc.setdefault("cybersev_demo_fixture", True)
        desc.setdefault("note", "[DEMO DATA] Synthetic Grype JSON demonstration fixture.")
        payload["descriptor"] = desc
    elif payload.get("bomFormat") == "CycloneDX":
        meta = dict(payload.get("metadata") or {})
        props = list(meta.get("properties") or [])
        if not any(isinstance(p, dict) and p.get("name") == "cybersev:demo_fixture" for p in props):
            props.append({"name": "cybersev:demo_fixture", "value": "[DEMO DATA] Synthetic CycloneDX 1.5 fixture"})
        meta["properties"] = props
        payload["metadata"] = meta
    elif "spdxVersion" in payload:
        cinfo = dict(payload.get("creationInfo") or {})
        cinfo.setdefault("comment", "[DEMO DATA] Synthetic SPDX 2.3 SBOM demonstration fixture.")
        payload["creationInfo"] = cinfo
    return doc


def build_demo_scan_documents() -> List[Dict[str, Any]]:
    """Public accessor for canonical demo Trivy & Grype JSON scan payloads."""
    return [_tag_demo_fixture_doc(d) for d in _build_demo_scan_documents()]


def build_demo_remediation_verify_scan() -> Dict[str, Any]:
    """Public accessor for the clean follow-up verification scan on DEV-BUILD-01."""
    return _tag_demo_fixture_doc(_build_demo_remediation_verify_scan())


def build_demo_sbom_documents() -> List[Dict[str, Any]]:
    """Public accessor for canonical CycloneDX 1.5 and SPDX 2.3 SBOM payloads."""
    return [_tag_demo_fixture_doc(d) for d in _build_demo_sbom_documents()]


def ensure_demo_organization(db: Session) -> OrganizationRecord:
    """Idempotently creates or returns the isolated CYBERSEV Demo Organization."""
    org = (
        db.query(OrganizationRecord)
        .filter(
            (OrganizationRecord.id == DEMO_ORG_ID) | (OrganizationRecord.slug == DEMO_ORG_SLUG)
        )
        .first()
    )
    if org:
        return org
    org = OrganizationRecord(
        id=DEMO_ORG_ID,
        name=DEMO_ORG_NAME,
        slug=DEMO_ORG_SLUG,
        is_active=True,
        created_at=time.time(),
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def ensure_demo_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str = "Demo Security Administrator",
    role: str = ROLE_ADMIN,
) -> UserRecord:
    """Creates or returns a demo-org user from runtime-supplied credentials (never hardcoded)."""
    org = ensure_demo_organization(db)
    email_clean = email.strip().lower()
    existing = db.query(UserRecord).filter(UserRecord.email == email_clean).first()
    if existing:
        if existing.org_id != org.id:
            raise ValueError(
                f"Email '{email_clean}' already belongs to another organization ('{existing.org_id}'). "
                "Refusing to reassign across tenants."
            )
        return existing
    user = UserRecord(
        id=f"usr-{uuid.uuid4().hex[:12]}",
        org_id=org.id,
        email=email_clean,
        full_name=full_name.strip(),
        password_hash=hash_password(password),
        role=role,
        is_active=True,
        created_at=time.time(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit_event(
        db=db,
        org_id=org.id,
        user_id=user.id,
        action="DEMO_USER_REGISTERED",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": user.email, "role": user.role, "demo": True},
    )
    return user


def _store_and_create_job(
    db: Session,
    *,
    org_id: str,
    asset_id: Optional[str],
    actor_user_id: Optional[str],
    ingestion_type: str,
    source_name: str,
    filename: str,
    payload: Dict[str, Any],
    total_records: int,
    metadata: Dict[str, Any],
) -> IngestionJobRecord:
    raw_bytes = json.dumps(payload, indent=2).encode("utf-8")
    file_hash = hashlib.sha256(raw_bytes).hexdigest()
    job_id = f"ing-{uuid.uuid4().hex[:12]}"
    safe_name = upload_security.sanitize_filename(filename, default_ext=".json")
    category = "sbom" if ingestion_type.startswith("SBOM_") else "scans"
    stored_path = object_storage.put_bytes(
        org_id=org_id,
        category=category,
        filename=f"{job_id}_{safe_name}",
        raw_bytes=raw_bytes,
        content_type="application/json",
        local_subdir=None,
        overwrite=False,
    )
    now_ts = time.time()
    job = IngestionJobRecord(
        id=job_id,
        org_id=org_id,
        asset_id=asset_id,
        uploaded_by_user_id=actor_user_id,
        ingestion_type=ingestion_type,
        source_name=source_name,
        filename=safe_name,
        file_hash=file_hash,
        file_size_bytes=len(raw_bytes),
        stored_path=stored_path,
        scan_timestamp=metadata.get("scan_timestamp"),
        upload_timestamp=now_ts,
        processing_status="Uploaded",
        total_records=total_records,
        metadata_json=json.dumps(metadata),
        created_at=now_ts,
        updated_at=now_ts,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _ingest_scan_if_missing(
    db: Session,
    session_factory: Any,
    *,
    org_id: str,
    actor_user_id: Optional[str],
    doc: Dict[str, Any],
    nvd_client: NVDClient,
    epss_client: EPSSClient,
    kev_client: KEVClient,
) -> Tuple[str, bool]:
    existing = (
        db.query(IngestionJobRecord)
        .filter(
            IngestionJobRecord.org_id == org_id,
            IngestionJobRecord.filename == doc["filename"],
            IngestionJobRecord.processing_status.in_(("Completed", "Completed with Errors")),
        )
        .first()
    )
    if existing:
        return existing.id, False

    parsed = (
        parse_trivy_report(doc["payload"])
        if doc["scanner"] == "Trivy"
        else parse_grype_report(doc["payload"])
    )
    job = _store_and_create_job(
        db,
        org_id=org_id,
        asset_id=doc["asset_id"],
        actor_user_id=actor_user_id,
        ingestion_type=f"SCAN_{doc['scanner'].upper()}",
        source_name=doc["scanner"],
        filename=doc["filename"],
        payload=doc["payload"],
        total_records=parsed["total_records"],
        metadata={"scanner": doc["scanner"], "scan_timestamp": parsed.get("scan_timestamp"), "demo_data": True},
    )
    execute_scan_ingestion_job(
        job.id,
        session_factory,
        nvd_client=nvd_client,
        epss_client=epss_client,
        kev_client=kev_client,
    )
    return job.id, True


def _ingest_sbom_if_missing(
    db: Session,
    session_factory: Any,
    *,
    org_id: str,
    actor_user_id: Optional[str],
    doc: Dict[str, Any],
    nvd_client: NVDClient,
    epss_client: EPSSClient,
    kev_client: KEVClient,
) -> Tuple[str, bool]:
    existing = (
        db.query(IngestionJobRecord)
        .filter(
            IngestionJobRecord.org_id == org_id,
            IngestionJobRecord.filename == doc["filename"],
            IngestionJobRecord.processing_status.in_(("Completed", "Completed with Errors")),
        )
        .first()
    )
    if existing:
        return existing.id, False

    parsed = parse_sbom_document(doc["payload"])
    job = _store_and_create_job(
        db,
        org_id=org_id,
        asset_id=doc["asset_id"],
        actor_user_id=actor_user_id,
        ingestion_type=f"SBOM_{parsed['sbom_format'].upper()}",
        source_name=parsed["sbom_format"],
        filename=doc["filename"],
        payload=doc["payload"],
        total_records=len(parsed["components"]) + len(parsed.get("errors", [])),
        metadata={"sbom_format": parsed["sbom_format"], "spec_version": parsed.get("spec_version"), "document_name": parsed.get("document_name"), "demo_data": True},
    )
    execute_sbom_ingestion_job(
        job.id,
        session_factory,
        nvd_client=nvd_client,
        epss_client=epss_client,
        kev_client=kev_client,
    )
    return job.id, True


def seed_demo_data(
    db: Session,
    session_factory: Any,
    *,
    actor_user: Optional[UserRecord] = None,
    nvd_client: Optional[NVDClient] = None,
    epss_client: Optional[EPSSClient] = None,
    kev_client: Optional[KEVClient] = None,
) -> Dict[str, Any]:
    """
    Idempotently populates `CYBERSEV Demo Organization` (`org-cybersev-demo`) across
    assets, Trivy/Grype scans, CycloneDX/SPDX SBOMs, real ML analyses, remediation
    lifecycle states, reports, report schedules, and HMAC-SHA512 audit records.
    """
    org = ensure_demo_organization(db)
    org_id = org.id

    if actor_user is None:
        actor_user = (
            db.query(UserRecord)
            .filter(UserRecord.org_id == org_id, UserRecord.role == ROLE_ADMIN, UserRecord.is_active.is_(True))
            .first()
        )
    actor_id = actor_user.id if actor_user else None

    nvd = nvd_client or get_nvd_client()
    epss = epss_client or get_epss_client()
    kev = kev_client or get_kev_client()

    # 1. Seed 8 synthetic enterprise assets idempotently
    assets_created = 0
    now_ts = time.time()
    for spec in DEMO_ASSETS:
        existing_asset = (
            db.query(AssetRecord)
            .filter(AssetRecord.org_id == org_id, AssetRecord.asset_id == spec["asset_id"])
            .first()
        )
        if existing_asset:
            continue
        rec = AssetRecord(
            asset_id=spec["asset_id"],
            org_id=org_id,
            asset_name=spec["asset_name"],
            asset_type=spec["asset_type"],
            hostname=spec["hostname"],
            ip_address=spec["ip_address"],
            operating_system=spec["operating_system"],
            operating_environment=spec["operating_environment"],
            environment=spec["environment"],
            criticality=spec["criticality"],
            internet_facing=spec["internet_facing"],
            contains_sensitive_data=spec["contains_sensitive_data"],
            business_criticality=spec["business_criticality"],
            affected_software=spec["affected_software"],
            owner=spec["owner"],
            owner_team=spec["owner_team"],
            business_unit=spec["business_unit"],
            location=spec["location"],
            description=spec["description"],
            tags_json=json.dumps(spec["tags"]),
            patch_available=spec["patch_available"],
            status="ACTIVE",
            is_demo=True,
            created_at=now_ts,
            updated_at=now_ts,
        )
        db.add(rec)
        assets_created += 1
    db.commit()
    if assets_created > 0:
        record_audit_event(
            db=db,
            org_id=org_id,
            user_id=actor_id,
            action="DEMO_ASSETS_SEEDED",
            resource_type="asset_inventory",
            resource_id=org_id,
            metadata={"assets_created": assets_created, "demo": True},
        )

    # 2. Run Trivy & Grype scanner ingestions through real parsers and ingestion_service
    scan_jobs_executed = 0
    for doc in build_demo_scan_documents():
        _, ran = _ingest_scan_if_missing(
            db,
            session_factory,
            org_id=org_id,
            actor_user_id=actor_id,
            doc=doc,
            nvd_client=nvd,
            epss_client=epss,
            kev_client=kev,
        )
        if ran:
            scan_jobs_executed += 1

    # 3. Run CycloneDX & SPDX SBOM ingestions
    sbom_jobs_executed = 0
    for doc in build_demo_sbom_documents():
        _, ran = _ingest_sbom_if_missing(
            db,
            session_factory,
            org_id=org_id,
            actor_user_id=actor_id,
            doc=doc,
            nvd_client=nvd,
            epss_client=epss,
            kev_client=kev,
        )
        if ran:
            sbom_jobs_executed += 1

    # 4. Run follow-up verification scan on DEV-BUILD-01 (xz-utils fixed to 5.6.1) before verification
    verify_scan_id, ran_verify_scan = _ingest_scan_if_missing(
        db,
        session_factory,
        org_id=org_id,
        actor_user_id=actor_id,
        doc=build_demo_remediation_verify_scan(),
        nvd_client=nvd,
        epss_client=epss,
        kev_client=kev,
    )
    if ran_verify_scan:
        scan_jobs_executed += 1

    # Refresh session view after background ingestion commits
    db.expire_all()

    # 5. Apply diverse remediation lifecycle states via real remediation_service (requires actor_user)
    remediation_actions = 0
    if actor_user is not None:
        def _find(cve: str, asset: str) -> Optional[FindingRecord]:
            return (
                db.query(FindingRecord)
                .filter(
                    FindingRecord.org_id == org_id,
                    FindingRecord.cve_id == cve,
                    FindingRecord.asset_id == asset,
                )
                .first()
            )

        def _is_untouched(fnd: Optional[FindingRecord]) -> bool:
            return fnd is not None and fnd.status in ("DISCOVERED", "OPEN")

        # (a) ASSIGNED: CVE-2024-3400 on AUTH-SRV-01
        f_auth = _find("CVE-2024-3400", "AUTH-SRV-01")
        if _is_untouched(f_auth):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_auth.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Identity & Network Security",
                priority_level="CRITICAL",
                instructions="[DEMO DATA] Apply PAN-OS 11.1.2-h3 hotfix and disable device telemetry until patched.",
            )
            remediation_actions += 1

        # (b) IN_PROGRESS: CVE-2023-34362 on STORAGE-01
        f_storage = _find("CVE-2023-34362", "STORAGE-01")
        if _is_untouched(f_storage):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_storage.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Enterprise Data Operations",
                priority_level="CRITICAL",
                instructions="[DEMO DATA] Isolate external HTTP/HTTPS endpoints and install MOVEit Transfer 2023.0.1.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_storage.id,
                actor=actor_user,
                target_status="IN_PROGRESS",
                reason="[DEMO DATA] Maintenance window started; applying vendor hotfix and auditing IIS logs.",
            )
            add_remediation_comment(
                db,
                org_id=org_id,
                finding_id=f_storage.id,
                actor=actor_user,
                body="[DEMO DATA] External HTTPS portal disabled pending Progress MOVEit Transfer cumulative patch.",
            )
            remediation_actions += 1

        # (c) VERIFICATION_PENDING (Awaiting Verification): CVE-2023-25690 on PROD-WEB-01
        f_web = _find("CVE-2023-25690", "PROD-WEB-01")
        if _is_untouched(f_web):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_web.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Edge Infrastructure & SRE",
                priority_level="CRITICAL",
                instructions="[DEMO DATA] Upgrade apache2 package to >= 2.4.56-1 on edge ingress.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_web.id,
                actor=actor_user,
                target_status="IN_PROGRESS",
                reason="[DEMO DATA] Rolling ingress patch in progress.",
            )
            asyncio.run(
                submit_remediation_evidence(
                    db,
                    org_id=org_id,
                    finding_id=f_web.id,
                    actor=actor_user,
                    explanation="[DEMO DATA] Upgraded apache2 to 2.4.56-1 and reloaded mod_proxy configuration.",
                    fixed_version="2.4.56-1",
                    remediation_notes="[DEMO DATA] Ready for verification re-scan.",
                    submit_for_verification=True,
                )
            )
            remediation_actions += 1

        # (d) VERIFIED: CVE-2024-21626 on CLOUD-APP-01
        f_cloud = _find("CVE-2024-21626", "CLOUD-APP-01")
        if _is_untouched(f_cloud):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_cloud.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Cloud Security & Platform",
                priority_level="HIGH",
                instructions="[DEMO DATA] Upgrade container node runc runtime to 1.1.12+.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_cloud.id,
                actor=actor_user,
                target_status="IN_PROGRESS",
                reason="[DEMO DATA] Rolling node pool upgrade started.",
            )
            evd_cloud = asyncio.run(
                submit_remediation_evidence(
                    db,
                    org_id=org_id,
                    finding_id=f_cloud.id,
                    actor=actor_user,
                    explanation="[DEMO DATA] Updated containerd/runc package on Kubernetes worker pool to v1.1.12.",
                    fixed_version="1.1.12",
                    submit_for_verification=True,
                )
            )
            verify_finding_remediation(
                db,
                org_id=org_id,
                finding_id=f_cloud.id,
                actor=actor_user,
                method="MANUAL",
                outcome="VERIFIED_FIXED",
                evidence_ids=[evd_cloud.id],
                note="[DEMO DATA] Node runtime check confirmed runc 1.1.12 active across cluster.",
            )
            remediation_actions += 1

        # (e) CLOSED via automated follow-up Trivy scan: CVE-2024-3094 on DEV-BUILD-01
        f_dev = _find("CVE-2024-3094", "DEV-BUILD-01")
        if _is_untouched(f_dev):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_dev.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Developer Productivity",
                priority_level="CRITICAL",
                instructions="[DEMO DATA] Replace compromised xz-utils 5.6.0 with verified clean 5.6.1.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_dev.id,
                actor=actor_user,
                target_status="IN_PROGRESS",
                reason="[DEMO DATA] Rebuilding CI runner base image without backdoored liblzma.",
            )
            evd_dev = asyncio.run(
                submit_remediation_evidence(
                    db,
                    org_id=org_id,
                    finding_id=f_dev.id,
                    actor=actor_user,
                    explanation="[DEMO DATA] Replaced xz-utils 5.6.0 with clean 5.6.1 and ran follow-up Trivy scan.",
                    fixed_version="5.6.1",
                    submit_for_verification=True,
                )
            )
            verify_finding_remediation(
                db,
                org_id=org_id,
                finding_id=f_dev.id,
                actor=actor_user,
                method="SCANNER",
                scan_id=verify_scan_id,
                evidence_ids=[evd_dev.id],
                note="[DEMO DATA] Verified against clean follow-up Trivy scan of DEV-BUILD-01.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_dev.id,
                actor=actor_user,
                target_status="CLOSED",
                reason="[DEMO DATA] Automated scanner verification passed; closing finding.",
            )
            remediation_actions += 1

        # (f) DEFERRED: CVE-2024-11357 on MONITOR-01 (non-internet-facing staging server)
        f_deferred = _find("CVE-2024-11357", "MONITOR-01")
        if _is_untouched(f_deferred):
            assign_or_reassign_finding(
                db,
                org_id=org_id,
                finding_id=f_deferred.id,
                actor=actor_user,
                assignee_user_id=actor_user.id,
                owner_team="Site Reliability Engineering",
                priority_level="MEDIUM",
                instructions="[DEMO DATA] Upgrade goodlayers-core plugin to >= 2.0.10 during next staging release.",
            )
            transition_finding_lifecycle(
                db,
                org_id=org_id,
                finding_id=f_deferred.id,
                actor=actor_user,
                target_status="DEFERRED",
                reason="[DEMO DATA] Deferred to scheduled sprint window; staging console restricted to internal VPN.",
            )
            remediation_actions += 1

        # (g) ACCEPTED_RISK: CVE-2024-20910 on PROD-DB-01 (formal ADMIN risk acceptance exception)
        f_accepted = _find("CVE-2024-20910", "PROD-DB-01")
        if _is_untouched(f_accepted):
            req_acc = create_risk_acceptance_request(
                db,
                org_id=org_id,
                finding_id=f_accepted.id,
                actor=actor_user,
                risk_owner="Database Reliability Engineering",
                business_justification="[DEMO DATA] Low-severity info disclosure requires high privilege and cannot be patched before Q2 Oracle RU window.",
                compensating_controls="[DEMO DATA] Segmented VPC subnet, MFA bastion access, and SIEM query auditing enabled.",
                expires_at=time.time() + (90.0 * 86400.0),
                supporting_evidence="[DEMO DATA] DB segmentation verification ticket #DB-2026-104.",
            )
            decide_risk_acceptance_request(
                db,
                org_id=org_id,
                finding_id=f_accepted.id,
                request_id=req_acc.id,
                actor=actor_user,
                approved=True,
                approval_note="[DEMO DATA] Compensating database perimeter controls verified; exception granted for 90 days.",
            )
            remediation_actions += 1

    # 6. Run real ML /analyze evaluations & signed AuditCertificates across all 4 ML classes
    from backend.app.api.routes.analyze import _execute_analysis

    pipeline = get_inference_pipeline()
    evaluations_created = 0
    for item in DEMO_ANALYSES:
        exists_eval = (
            db.query(RiskEvaluationRecord)
            .filter(
                RiskEvaluationRecord.org_id == org_id,
                RiskEvaluationRecord.cve_id == item["cve_id"],
                RiskEvaluationRecord.asset_id == item["asset_id"],
            )
            .first()
        )
        if exists_eval:
            continue
        _execute_analysis(
            AnalyzeRequest(
                cve_id=item["cve_id"],
                description=item["description"],
                cpe_vendor=item["cpe_vendor"],
                cpe_product=item["cpe_product"],
                asset_id=item["asset_id"],
                cwe_id=item["cwe_id"],
            ),
            pipeline,
            db=db,
            current_user=actor_user if actor_user is not None else UserRecord(id=None, org_id=org_id, role=ROLE_ADMIN),
            epss_client=epss,
            kev_client=kev,
        )
        evaluations_created += 1

    # 7. Generate demo PDF / CSV / JSON reports & schedule via reporting_service (idempotent)
    reports_created = 0
    for rtype, fmt in DEMO_REPORT_SPECS:
        already_rep = (
            db.query(GeneratedReportRecord)
            .filter(
                GeneratedReportRecord.org_id == org_id,
                GeneratedReportRecord.report_type == rtype,
                GeneratedReportRecord.export_format == fmt,
            )
            .first()
        )
        if already_rep:
            continue
        reporting_service.generate_organization_report(
            db,
            org_id=org_id,
            actor=actor_user,
            report_type=rtype,
            export_format=fmt,
            filters=analytics_service._normalized_filters_dict(),
        )
        reports_created += 1

    schedules_created = 0
    if actor_user is not None:
        sched_name = DEMO_SCHEDULE_SPEC["name"]
        existing_sched = (
            db.query(ReportScheduleRecord)
            .filter(ReportScheduleRecord.org_id == org_id, ReportScheduleRecord.name == sched_name)
            .first()
        )
        if not existing_sched:
            reporting_service.create_report_schedule(
                db,
                org_id=org_id,
                actor=actor_user,
                name=sched_name,
                report_type=DEMO_SCHEDULE_SPEC["report_type"],
                export_format=DEMO_SCHEDULE_SPEC["export_format"],
                frequency=DEMO_SCHEDULE_SPEC["frequency"],
                filters=analytics_service._normalized_filters_dict(),
                is_enabled=DEMO_SCHEDULE_SPEC["is_enabled"],
            )
            schedules_created += 1

    return {
        "org_id": org_id,
        "org_name": org.name,
        "assets_created": assets_created,
        "scan_jobs_executed": scan_jobs_executed,
        "sbom_jobs_executed": sbom_jobs_executed,
        "remediation_actions": remediation_actions,
        "evaluations_created": evaluations_created,
        "reports_created": reports_created,
        "schedules_created": schedules_created,
        "summary": get_demo_summary(db),
    }


def get_demo_summary(db: Session) -> Dict[str, Any]:
    """Returns exact persisted row counts strictly scoped to CYBERSEV Demo Organization."""
    org = (
        db.query(OrganizationRecord)
        .filter((OrganizationRecord.id == DEMO_ORG_ID) | (OrganizationRecord.slug == DEMO_ORG_SLUG))
        .first()
    )
    if not org:
        return {"exists": False, "org_id": DEMO_ORG_ID}
    oid = org.id
    return {
        "exists": True,
        "org_id": oid,
        "org_name": org.name,
        "users": db.query(UserRecord).filter(UserRecord.org_id == oid).count(),
        "assets": db.query(AssetRecord).filter(AssetRecord.org_id == oid).count(),
        "ingestion_jobs": db.query(IngestionJobRecord).filter(IngestionJobRecord.org_id == oid).count(),
        "sbom_documents": db.query(SBOMDocumentRecord).filter(SBOMDocumentRecord.org_id == oid).count(),
        "sbom_components": db.query(SBOMComponentRecord).filter(SBOMComponentRecord.org_id == oid).count(),
        "findings": db.query(FindingRecord).filter(FindingRecord.org_id == oid).count(),
        "remediation_assignments": db.query(RemediationAssignmentRecord).filter(RemediationAssignmentRecord.org_id == oid).count(),
        "remediation_evidence": db.query(RemediationEvidenceRecord).filter(RemediationEvidenceRecord.org_id == oid).count(),
        "verification_records": db.query(VerificationRecord).filter(VerificationRecord.org_id == oid).count(),
        "risk_evaluations": db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.org_id == oid).count(),
        "audit_certificates": db.query(AuditCertificateRecord).filter(AuditCertificateRecord.org_id == oid).count(),
        "audit_logs": db.query(AuditLogRecord).filter(AuditLogRecord.org_id == oid).count(),
        "generated_reports": db.query(GeneratedReportRecord).filter(GeneratedReportRecord.org_id == oid).count(),
        "report_schedules": db.query(ReportScheduleRecord).filter(ReportScheduleRecord.org_id == oid).count(),
        "notifications": db.query(NotificationRecord).filter(NotificationRecord.org_id == oid).count(),
    }


def cleanup_demo_data(db: Session, *, remove_org_and_users: bool = False) -> Dict[str, Any]:
    """
    Reversibly deletes ONLY records belonging to `CYBERSEV Demo Organization` (`org-cybersev-demo`)
    and removes its local upload/report files under `data/uploads/org-cybersev-demo/`.
    Shared reference data (`vulnerabilities`, `threat_intel`), Alembic tables, ML artifacts,
    and all other organizations remain completely untouched.
    """
    org = (
        db.query(OrganizationRecord)
        .filter((OrganizationRecord.id == DEMO_ORG_ID) | (OrganizationRecord.slug == DEMO_ORG_SLUG))
        .first()
    )
    if not org:
        return {"cleaned": False, "reason": "Demo organization not found.", "deleted": {}}

    oid = org.id
    deleted: Dict[str, int] = {}
    ordered_models = (
        AuditCertificateRecord,
        AuditLogRecord,
        NotificationRecord,
        SLAHistoryRecord,
        VerificationRecord,
        RiskAcceptanceRequestRecord,
        RemediationEvidenceRecord,
        RemediationCommentRecord,
        RemediationActivityRecord,
        RemediationAssignmentRecord,
        GeneratedReportRecord,
        ReportScheduleRecord,
        RiskEvaluationRecord,
        FindingRecord,
        SBOMComponentRecord,
        SBOMDocumentRecord,
        IngestionJobRecord,
        VulnerabilityAssetMapping,
        SLAPolicyRecord,
        AssetRecord,
    )
    for model in ordered_models:
        cnt = db.query(model).filter(model.org_id == oid).delete(synchronize_session=False)
        deleted[model.__tablename__] = int(cnt)

    if remove_org_and_users:
        deleted["users"] = int(db.query(UserRecord).filter(UserRecord.org_id == oid).delete(synchronize_session=False))
        deleted["organizations"] = int(db.query(OrganizationRecord).filter(OrganizationRecord.id == oid).delete(synchronize_session=False))

    db.commit()

    # Clean only the demo org's stored artifacts (Supabase bucket prefix + local directory)
    storage_cleanup = object_storage.delete_org_artifacts(oid)

    return {
        "cleaned": True,
        "org_id": oid,
        "removed_org_and_users": remove_org_and_users,
        "removed_storage_dir": bool(storage_cleanup.get("removed_local_dir", False)),
        "removed_remote_objects": int(storage_cleanup.get("deleted_remote_objects", 0)),
        "deleted": deleted,
    }
