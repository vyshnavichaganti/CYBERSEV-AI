import re
from typing import Dict, Any, Optional, List

CWE_DATABASE: Dict[str, Dict[str, str]] = {
    "CWE-79": {
        "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "category": "Injection",
        "description": "Software does not neutralize user-controllable input before placing it in output used as a web page.",
        "mitigation": "Context-aware output encoding, strict input validation, and Content Security Policy (CSP).",
    },
    "CWE-89": {
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "category": "Injection",
        "description": "Software constructs SQL commands using untrusted inputs without proper escaping or parameterized queries.",
        "mitigation": "Use parameterized queries (prepared statements), ORM abstractions, and principle of least privilege for database accounts.",
    },
    "CWE-787": {
        "name": "Out-of-bounds Write",
        "category": "Memory Corruption",
        "description": "Software writes data past the end, or before the beginning, of the intended buffer.",
        "mitigation": "Use memory-safe languages or safe abstractions; enforce strict bounds checking, ASLR, and stack canaries.",
    },
    "CWE-20": {
        "name": "Improper Input Validation",
        "category": "Data Validation",
        "description": "Software receives input but does not validate or incorrectly validates that input conforms to expected specifications.",
        "mitigation": "Adopt strict allowlist input validation schemas before processing any untrusted input.",
    },
    "CWE-125": {
        "name": "Out-of-bounds Read",
        "category": "Memory Corruption",
        "description": "Software reads data past the end, or before the beginning, of the intended buffer.",
        "mitigation": "Validate array index and pointer arithmetic boundaries prior to read operations.",
    },
    "CWE-416": {
        "name": "Use After Free",
        "category": "Memory Corruption",
        "description": "Referencing memory after it has been freed can cause a program to crash or execute arbitrary code.",
        "mitigation": "Set pointers to NULL immediately after freeing; adopt smart pointers or garbage-collected runtimes.",
    },
    "CWE-22": {
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "category": "File Handling",
        "description": "Software uses external input to construct a pathname intended to identify a directory located within a restricted root.",
        "mitigation": "Resolve canonical paths and verify the resolved path remains inside the intended base directory.",
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "category": "Session Management",
        "description": "Web server does not verify that a well-formed request originated from the intended user context.",
        "mitigation": "Enforce anti-CSRF tokens (SameSite cookie attributes, double submit cookies, or custom headers).",
    },
    "CWE-434": {
        "name": "Unrestricted Upload of File with Dangerous Type",
        "category": "File Handling",
        "description": "Software allows the attacker to upload or transfer files of dangerous types that can be directly executed.",
        "mitigation": "Store uploads outside the web root, randomize filenames, validate file content headers, and disable execution permissions.",
    },
    "CWE-502": {
        "name": "Deserialization of Untrusted Data",
        "category": "Data Processing",
        "description": "Software deserializes untrusted data without sufficiently verifying the resulting data is valid.",
        "mitigation": "Avoid native object serialization (e.g., Python pickle, Java native serialization); use safe data serialization like JSON/protobuf.",
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "category": "Authentication",
        "description": "Software improperly authenticates an actor claiming a specific identity.",
        "mitigation": "Implement robust multi-factor authentication, secure session handling, and rate limit authentication endpoints.",
    },
    "CWE-862": {
        "name": "Missing Authorization",
        "category": "Authorization",
        "description": "Software does not perform an authorization check when an actor attempts to access a resource.",
        "mitigation": "Implement centralized role-based (RBAC) or attribute-based (ABAC) access control across all API handlers.",
    },
    "CWE-94": {
        "name": "Improper Control of Generation of Code ('Code Injection')",
        "category": "Injection",
        "description": "Software constructs all or part of a code segment using externally-influenced input.",
        "mitigation": "Avoid dynamic code evaluation (`eval`, `exec`); isolate code execution in sandboxed environments.",
    },
    "CWE-78": {
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "category": "Injection",
        "description": "Software constructs an operating system command using externally-influenced input without neutralization.",
        "mitigation": "Avoid direct shell command execution; pass arguments as discrete arrays without shell interpolation.",
    },
    "CWE-770": {
        "name": "Allocation of Resources Without Limits or Throttling",
        "category": "Resource Management",
        "description": "Software allocates a resource without imposing any limit on the size or quantity of the allocated resource.",
        "mitigation": "Enforce strict request body size limits, rate limiting, and resource consumption ceilings.",
    },
    "CWE-400": {
        "name": "Uncontrolled Resource Consumption ('Resource Exhaustion')",
        "category": "Resource Management",
        "description": "Software does not properly restrict the size or amount of resources that can be consumed by an actor.",
        "mitigation": "Enforce timeouts, maximum iteration limits, and memory usage thresholds on untrusted inputs.",
    },
    "CWE-306": {
        "name": "Missing Authentication for Critical Function",
        "category": "Authentication",
        "description": "Software does not require authentication for any of its critical functions.",
        "mitigation": "Require strong authentication for all sensitive and administrative endpoints.",
    },
    "CWE-269": {
        "name": "Improper Privilege Management",
        "category": "Privilege Management",
        "description": "Software does not properly assign, modify, track, or limit privileges for an actor.",
        "mitigation": "Adhere strictly to the principle of least privilege and drop elevated privileges immediately after execution.",
    },
    "CWE-200": {
        "name": "Exposure of Sensitive Information to an Unauthorized Actor",
        "category": "Information Disclosure",
        "description": "Software exposes sensitive information to an actor that is not explicitly authorized to access the information.",
        "mitigation": "Sanitize API responses, restrict stack traces in production, and encrypt sensitive data at rest and in transit.",
    },
}


class CWERegistry:
    """
    Registry for Common Weakness Enumeration (CWE) information.
    Used exclusively for downstream contextual risk enrichment and security recommendations.
    CRITICAL POLICY: CWE features are NEVER fed into the ML severity prediction model to avoid target leakage.
    """

    @staticmethod
    def get_cwe_details(cwe_id: str) -> Dict[str, Any]:
        """Returns normalized CWE metadata."""
        if not cwe_id:
            return CWERegistry._unknown_cwe("CWE-UNKNOWN")

        cwe_clean = str(cwe_id).strip().upper()
        if not cwe_clean.startswith("CWE-"):
            if cwe_clean.isdigit():
                cwe_clean = f"CWE-{cwe_clean}"
            else:
                cwe_clean = f"CWE-{cwe_clean}"

        if cwe_clean in CWE_DATABASE:
            info = CWE_DATABASE[cwe_clean]
            return {
                "cwe_id": cwe_clean,
                "name": info["name"],
                "category": info["category"],
                "description": info["description"],
                "mitigation": info["mitigation"],
                "mitigations": [info["mitigation"]],
                "is_known_cwe": True,
            }

        return CWERegistry._unknown_cwe(cwe_clean)

    @staticmethod
    def get(cwe_id: str) -> Dict[str, Any]:
        """Convenience alias for get_cwe_details with mitigations list."""
        meta = CWERegistry.get_cwe_details(cwe_id)
        if "mitigations" not in meta:
            meta["mitigations"] = [meta.get("mitigation", "Follow standard defensive programming controls.")]
        return meta

    @staticmethod
    def extract_cwe_from_text(text: str) -> Optional[str]:
        """Extracts first referenced CWE identifier from advisory text or descriptions."""
        if not text:
            return None
        match = re.search(r"\b(CWE[-_]\d+)\b", text, re.IGNORECASE)
        if match:
            cwe_raw = match.group(1).upper().replace("_", "-")
            return cwe_raw
        return None

    @staticmethod
    def _unknown_cwe(cwe_id: str) -> Dict[str, Any]:
        return {
            "cwe_id": cwe_id if cwe_id else "CWE-UNKNOWN",
            "name": "General Software Weakness",
            "category": "General Flaw",
            "description": "Security weakness identifier not specifically indexed in standard Top CWE catalog.",
            "mitigation": "Follow defensive programming practices, vendor advisories, and defense-in-depth controls.",
            "is_known_cwe": False,
        }
