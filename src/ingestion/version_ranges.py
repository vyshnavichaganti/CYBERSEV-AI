import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
from packaging.version import InvalidVersion, Version as Pep440Version

_ECOSYSTEM_CANONICAL: Dict[str, str] = {
    "pypi": "python",
    "pip": "python",
    "pipenv": "python",
    "poetry": "python",
    "python": "python",
    "wheel": "python",
    "npm": "javascript",
    "yarn": "javascript",
    "pnpm": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "node-pkg": "javascript",
    "javascript": "javascript",
    "cargo": "rust",
    "rust": "rust",
    "rust-crate": "rust",
    "golang": "golang",
    "go": "golang",
    "gomod": "golang",
    "go-module": "golang",
    "maven": "maven",
    "gradle": "maven",
    "java": "maven",
    "java-archive": "maven",
    "pom": "maven",
    "jar": "maven",
    "war": "maven",
    "nuget": "dotnet",
    "dotnet": "dotnet",
    "composer": "php",
    "php": "php",
    "packagist": "php",
    "gem": "ruby",
    "rubygems": "ruby",
    "bundler": "ruby",
    "ruby": "ruby",
    "apk": "alpine",
    "alpine": "alpine",
    "deb": "debian",
    "debian": "debian",
    "ubuntu": "debian",
    "rpm": "rpm",
    "redhat": "rpm",
    "rhel": "rpm",
    "centos": "rpm",
    "fedora": "rpm",
}

_GENERIC_ECOSYSTEMS = {
    "",
    "unknown",
    "library",
    "application",
    "os-pkg",
    "sbom",
    "spdx-package",
    "framework",
}

_SEMVER_ECOSYSTEMS = {"javascript", "rust", "golang", "dotnet", "php", "ruby"}

_SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

_MAVEN_RE = re.compile(
    r"^(\d+(?:\.\d+){0,3})(?:[-.]([A-Za-z][0-9A-Za-z_-]*))?$"
)

_ALPINE_RE = re.compile(r"^(\d+(?:\.\d+){1,4})(?:-r(\d+))?$")
_GENERIC_NUM_RE = re.compile(r"^\d+(?:\.\d+){0,4}$")

_MAVEN_QUALIFIER_RANK: Dict[str, int] = {
    "alpha": -5,
    "a": -5,
    "beta": -4,
    "b": -4,
    "milestone": -3,
    "m": -3,
    "rc": -2,
    "cr": -2,
    "snapshot": -1,
    "final": 0,
    "ga": 0,
    "release": 0,
    "sp": 1,
}


def normalize_ecosystem(raw_ecosystem: Optional[str]) -> str:
    """Normalizes package ecosystem labels into canonical comparison families."""
    val = (raw_ecosystem or "").strip().lower()
    if val in _GENERIC_ECOSYSTEMS:
        return ""
    return _ECOSYSTEM_CANONICAL.get(val, val)


def _has_disallowed_syntax(raw_ver: str) -> bool:
    s = raw_ver.strip()
    if not s:
        return True
    if any(ch in s for ch in ("*", "?", "~", "^", "<", ">", "=", "!", " ", ",")):
        return True
    lower = s.lower()
    if lower.startswith(("git+", "http://", "https://", "sha:", "rev:")):
        return True
    return False


def _parse_semver(raw_ver: str, *, allow_v_prefix: bool = True) -> Optional[Tuple[Tuple[int, int, int], int, Tuple[Tuple[int, int, str], ...]]]:
    s = raw_ver.strip()
    if not allow_v_prefix and s.lower().startswith("v"):
        return None
    m = _SEMVER_RE.match(s)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3) or 0)
    pre_str = m.group(4)
    if not pre_str:
        return (major, minor, patch), 1, ()
    pre_parts: List[Tuple[int, int, str]] = []
    for tok in pre_str.split("."):
        if tok.isdigit():
            pre_parts.append((0, int(tok), ""))
        else:
            pre_parts.append((1, 0, tok))
    return (major, minor, patch), 0, tuple(pre_parts)


def _compare_semver(ver_a: str, ver_b: str, *, ecosystem: str) -> Optional[int]:
    allow_v = ecosystem in ("golang", "javascript", "rust", "php", "ruby", "dotnet")
    pa = _parse_semver(ver_a, allow_v_prefix=allow_v)
    pb = _parse_semver(ver_b, allow_v_prefix=allow_v)
    if pa is None or pb is None:
        return None
    if pa[0] != pb[0]:
        return -1 if pa[0] < pb[0] else 1
    if pa[1] != pb[1]:
        return -1 if pa[1] < pb[1] else 1
    if pa[1] == 1:
        return 0
    for a_tok, b_tok in zip(pa[2], pb[2]):
        if a_tok != b_tok:
            return -1 if a_tok < b_tok else 1
    if len(pa[2]) == len(pb[2]):
        return 0
    return -1 if len(pa[2]) < len(pb[2]) else 1


def _parse_maven(raw_ver: str) -> Optional[Tuple[Tuple[int, ...], int, int]]:
    s = raw_ver.strip()
    m = _MAVEN_RE.match(s)
    if not m:
        return None
    nums = [int(p) for p in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    qual = (m.group(2) or "").lower()
    if not qual:
        return tuple(nums), 0, 0
    q_match = re.match(r"^([a-z]+)[-_.]?(\d+)?$", qual)
    if not q_match:
        return None
    q_name = q_match.group(1)
    if q_name not in _MAVEN_QUALIFIER_RANK:
        return None
    q_num = int(q_match.group(2) or 0)
    return tuple(nums), _MAVEN_QUALIFIER_RANK[q_name], q_num


def _compare_maven(ver_a: str, ver_b: str) -> Optional[int]:
    pa = _parse_maven(ver_a)
    pb = _parse_maven(ver_b)
    if pa is None or pb is None:
        return None
    na, qa_rank, qa_num = pa
    nb, qb_rank, qb_num = pb
    max_len = max(len(na), len(nb))
    na_pad = na + (0,) * (max_len - len(na))
    nb_pad = nb + (0,) * (max_len - len(nb))
    if na_pad != nb_pad:
        return -1 if na_pad < nb_pad else 1
    if (qa_rank, qa_num) == (qb_rank, qb_num):
        return 0
    return -1 if (qa_rank, qa_num) < (qb_rank, qb_num) else 1


def _compare_alpine(ver_a: str, ver_b: str) -> Optional[int]:
    ma = _ALPINE_RE.match(ver_a.strip())
    mb = _ALPINE_RE.match(ver_b.strip())
    if not ma or not mb:
        return None
    na = tuple(int(x) for x in ma.group(1).split("."))
    nb = tuple(int(x) for x in mb.group(1).split("."))
    max_len = max(len(na), len(nb))
    na_pad = na + (0,) * (max_len - len(na))
    nb_pad = nb + (0,) * (max_len - len(nb))
    if na_pad != nb_pad:
        return -1 if na_pad < nb_pad else 1
    ra = int(ma.group(2) or 0)
    rb = int(mb.group(2) or 0)
    if ra == rb:
        return 0
    return -1 if ra < rb else 1


def _compare_generic_numeric(ver_a: str, ver_b: str) -> Optional[int]:
    sa, sb = ver_a.strip(), ver_b.strip()
    if not _GENERIC_NUM_RE.match(sa) or not _GENERIC_NUM_RE.match(sb):
        return None
    na = tuple(int(x) for x in sa.split("."))
    nb = tuple(int(x) for x in sb.split("."))
    max_len = max(len(na), len(nb))
    na_pad = na + (0,) * (max_len - len(na))
    nb_pad = nb + (0,) * (max_len - len(nb))
    if na_pad == nb_pad:
        return 0
    return -1 if na_pad < nb_pad else 1


def compare_versions(
    ver_a: Optional[str],
    ver_b: Optional[str],
    ecosystem: Optional[str],
) -> Optional[int]:
    """
    Compares two version strings using ecosystem-appropriate semantics.
    Returns -1 (<), 0 (==), 1 (>), or None if syntax or ecosystem rules are unsupported/ambiguous.
    """
    if not ver_a or not ver_b:
        return None
    sa = str(ver_a).strip()
    sb = str(ver_b).strip()
    if _has_disallowed_syntax(sa) or _has_disallowed_syntax(sb):
        return None

    eco = normalize_ecosystem(ecosystem)

    if eco == "python":
        try:
            va = Pep440Version(sa)
            vb = Pep440Version(sb)
        except InvalidVersion:
            return None
        return -1 if va < vb else (1 if va > vb else 0)

    if eco in _SEMVER_ECOSYSTEMS:
        return _compare_semver(sa, sb, ecosystem=eco)

    if eco == "maven":
        return _compare_maven(sa, sb)

    if eco == "alpine":
        return _compare_alpine(sa, sb)

    if eco == "":
        return _compare_generic_numeric(sa, sb)

    # Unsupported ecosystems (e.g. Debian/RPM epoch/tilde rules or custom vendor formats) fail closed
    return None


def evaluate_single_range(
    installed_version: str,
    ecosystem: Optional[str],
    rng: Dict[str, Any],
) -> str:
    """
    Evaluates an installed version against a single NVD CPE/advisory version range.
    Returns one of: 'IN_RANGE', 'OUT_OF_RANGE', 'AMBIGUOUS', 'ECOSYSTEM_MISMATCH'.
    """
    rng_eco = normalize_ecosystem(rng.get("ecosystem"))
    comp_eco = normalize_ecosystem(ecosystem)
    if rng_eco and comp_eco and rng_eco != comp_eco:
        return "ECOSYSTEM_MISMATCH"

    eval_eco = comp_eco or rng_eco

    exact_ver = rng.get("exact_version")
    if not exact_ver and rng.get("criteria"):
        parts = str(rng["criteria"]).split(":")
        if len(parts) >= 6 and parts[1] == "2.3" and parts[5] not in ("*", "-", ""):
            exact_ver = parts[5]

    v_start_inc = rng.get("versionStartIncluding")
    v_start_exc = rng.get("versionStartExcluding")
    v_end_inc = rng.get("versionEndIncluding")
    v_end_exc = rng.get("versionEndExcluding")
    fixed_versions: Sequence[str] = rng.get("fixed_versions") or []

    has_bounds = any(
        x is not None and str(x).strip() != ""
        for x in (exact_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc)
    ) or bool(fixed_versions)

    if not has_bounds:
        return "AMBIGUOUS"

    if exact_ver and not any((v_start_inc, v_start_exc, v_end_inc, v_end_exc)):
        cmp_eq = compare_versions(installed_version, str(exact_ver), eval_eco)
        if cmp_eq is None:
            return "AMBIGUOUS"
        return "IN_RANGE" if cmp_eq == 0 else "OUT_OF_RANGE"

    checks: List[Tuple[str, Optional[int]]] = []
    if v_start_inc:
        checks.append(("ge", compare_versions(installed_version, str(v_start_inc), eval_eco)))
    if v_start_exc:
        checks.append(("gt", compare_versions(installed_version, str(v_start_exc), eval_eco)))
    if v_end_inc:
        checks.append(("le", compare_versions(installed_version, str(v_end_inc), eval_eco)))
    if v_end_exc:
        checks.append(("lt", compare_versions(installed_version, str(v_end_exc), eval_eco)))
    elif not v_end_inc and fixed_versions:
        # Handle single or multi-branch fixed versions conservatively:
        # Select matching major.minor (or single) threshold; fail closed if ambiguous.
        parsed_fixes: List[Tuple[str, Optional[int]]] = []
        comp_nums = re.match(r"^v?(\d+)(?:\.(\d+))?", str(installed_version).strip())
        branch_matches: List[str] = []
        if comp_nums and len(fixed_versions) > 1:
            maj_min = (comp_nums.group(1), comp_nums.group(2))
            for fv in fixed_versions:
                f_nums = re.match(r"^v?(\d+)(?:\.(\d+))?", str(fv).strip())
                if f_nums and (f_nums.group(1), f_nums.group(2)) == maj_min:
                    branch_matches.append(str(fv))
        candidates = branch_matches if branch_matches else ([str(fixed_versions[0])] if len(fixed_versions) == 1 else [])
        if not candidates:
            # Multi-branch fixes without matching minor branch: only safe if >= max(fixed_versions) or <= all
            all_cmps = [compare_versions(installed_version, str(fv), eval_eco) for fv in fixed_versions]
            if any(c is None for c in all_cmps):
                return "AMBIGUOUS"
            if all(c >= 0 for c in all_cmps):
                return "OUT_OF_RANGE"
            return "AMBIGUOUS"
        for cand in candidates:
            parsed_fixes.append(("lt", compare_versions(installed_version, cand, eval_eco)))
        checks.extend(parsed_fixes)

    if not checks or any(res is None for _, res in checks):
        return "AMBIGUOUS"

    for op, cmp_val in checks:
        assert cmp_val is not None
        if op == "ge" and cmp_val < 0:
            return "OUT_OF_RANGE"
        if op == "gt" and cmp_val <= 0:
            return "OUT_OF_RANGE"
        if op == "le" and cmp_val > 0:
            return "OUT_OF_RANGE"
        if op == "lt" and cmp_val >= 0:
            return "OUT_OF_RANGE"

    return "IN_RANGE"


def evaluate_version_against_ranges(
    installed_version: Optional[str],
    ecosystem: Optional[str],
    ranges: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Evaluates an installed package version across multiple NVD/advisory vulnerable ranges.
    Returns status in: 'IN_RANGE', 'OUT_OF_RANGE', 'AMBIGUOUS', 'ECOSYSTEM_MISMATCH', 'MISSING_VERSION'.
    """
    if not installed_version or not str(installed_version).strip():
        return {
            "status": "MISSING_VERSION",
            "matched_ranges": [],
            "fixed_version": None,
            "reason": "Component lacks an installed version; cannot evaluate vulnerability ranges.",
        }

    if not ranges:
        return {
            "status": "AMBIGUOUS",
            "matched_ranges": [],
            "fixed_version": None,
            "reason": "Vulnerability record provides no authoritative version-range bounds.",
        }

    matched: List[Dict[str, Any]] = []
    ambiguous = False
    out_of_range = 0
    eco_mismatch = 0

    for rng in ranges:
        verdict = evaluate_single_range(str(installed_version).strip(), ecosystem, rng)
        if verdict == "IN_RANGE":
            matched.append(rng)
        elif verdict == "OUT_OF_RANGE":
            out_of_range += 1
        elif verdict == "ECOSYSTEM_MISMATCH":
            eco_mismatch += 1
        else:
            ambiguous = True

    if matched:
        fixed_cands = []
        for mr in matched:
            if mr.get("versionEndExcluding"):
                fixed_cands.append(str(mr["versionEndExcluding"]))
            for fv in (mr.get("fixed_versions") or []):
                if str(fv) not in fixed_cands:
                    fixed_cands.append(str(fv))
        return {
            "status": "IN_RANGE",
            "matched_ranges": matched,
            "fixed_version": ", ".join(fixed_cands) if fixed_cands else None,
            "reason": f"Installed version '{installed_version}' falls within {len(matched)} vulnerable version range(s).",
        }

    if ambiguous:
        return {
            "status": "AMBIGUOUS",
            "matched_ranges": [],
            "fixed_version": None,
            "reason": f"Version '{installed_version}' or range semantics for ecosystem '{ecosystem or 'generic'}' could not be unambiguously evaluated.",
        }

    if eco_mismatch > 0 and out_of_range == 0:
        return {
            "status": "ECOSYSTEM_MISMATCH",
            "matched_ranges": [],
            "fixed_version": None,
            "reason": f"Vulnerability range ecosystem does not match component ecosystem '{ecosystem}'.",
        }

    return {
        "status": "OUT_OF_RANGE",
        "matched_ranges": [],
        "fixed_version": None,
        "reason": f"Installed version '{installed_version}' is outside all {out_of_range} evaluated vulnerable range(s).",
    }
