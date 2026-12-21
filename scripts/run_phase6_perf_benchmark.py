"""
Phase 6 Controlled Synthetic Performance & Load Benchmark for CYBERSEV-AI.
Runs strictly against an isolated temporary SQLite database (`IsolatedTestDatabase`)
so `data/cybersev.db` is never touched or mutated.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List
from unittest.mock import patch

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)

os.environ.setdefault("CYBERSEV_SKIP_STARTUP_INIT", "1")
_BOOT_TMP_UPLOADS = tempfile.mkdtemp(prefix="cybersev_perf_boot_")
os.environ["UPLOAD_STORAGE_DIR"] = _BOOT_TMP_UPLOADS

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import AssetRecord, FindingRecord, SBOMComponentRecord, SBOMDocumentRecord, IngestionJobRecord
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 2)


def _measure_calls(name: str, fn, count: int) -> Dict[str, Any]:
    latencies: List[float] = []
    errors = 0
    wall_start = time.perf_counter()
    for _ in range(count):
        t0 = time.perf_counter()
        res = fn()
        latencies.append((time.perf_counter() - t0) * 1000.0)
        if res.status_code >= 400:
            errors += 1
    wall_ms = (time.perf_counter() - wall_start) * 1000.0
    latencies.sort()
    return {
        "operation": name,
        "requests": count,
        "concurrency": 1,
        "errors": errors,
        "error_rate_pct": round((errors / count) * 100.0, 2),
        "total_wall_ms": round(wall_ms, 2),
        "mean_ms": round(sum(latencies) / len(latencies), 2),
        "p50_ms": _percentile(latencies, 50),
        "p95_ms": _percentile(latencies, 95),
        "p99_ms": _percentile(latencies, 99),
        "max_ms": round(latencies[-1], 2),
    }


def _measure_concurrent(name: str, fn, total_requests: int, workers: int) -> Dict[str, Any]:
    latencies: List[float] = []
    errors = 0
    wall_start = time.perf_counter()

    def _one():
        t0 = time.perf_counter()
        res = fn()
        return res.status_code, (time.perf_counter() - t0) * 1000.0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_one) for _ in range(total_requests)]
        for fut in as_completed(futs):
            status_code, elapsed = fut.result()
            latencies.append(elapsed)
            if status_code >= 400:
                errors += 1

    wall_ms = (time.perf_counter() - wall_start) * 1000.0
    latencies.sort()
    return {
        "operation": name,
        "requests": total_requests,
        "concurrency": workers,
        "errors": errors,
        "error_rate_pct": round((errors / total_requests) * 100.0, 2),
        "total_wall_ms": round(wall_ms, 2),
        "throughput_rps": round(total_requests / max(wall_ms / 1000.0, 0.001), 2),
        "mean_ms": round(sum(latencies) / len(latencies), 2),
        "p50_ms": _percentile(latencies, 50),
        "p95_ms": _percentile(latencies, 95),
        "p99_ms": _percentile(latencies, 99),
        "max_ms": round(latencies[-1], 2),
    }


def run_benchmark() -> Dict[str, Any]:
    tmp_storage = tempfile.mkdtemp(prefix="cybersev_perf_")
    os.environ["UPLOAD_STORAGE_DIR"] = tmp_storage
    from backend.app.core.config import settings
    orig_rate = settings.RATE_LIMIT_REQUESTS
    settings.RATE_LIMIT_REQUESTS = 10000  # isolate DB/API latency from client throttling in perf test

    def _fake_nvd(self, cve_id: str, db=None):
        return {
            "cve_id": cve_id,
            "description": "Synthetic benchmark advisory description.",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "cpe_vendor": "vendor",
            "cpe_product": "pkg",
            "source": "BENCH_FIXTURE_NVD",
            "availability_status": "AVAILABLE",
        }

    def _fake_epss(self, cve_ids):
        return {
            str(c).upper(): {
                "epss_score": 0.25,
                "epss_percentile": 0.60,
                "source": "BENCH_FIXTURE_EPSS",
                "status": "CACHED",
                "is_live_data": False,
            }
            for c in cve_ids
        }

    upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", tmp_storage)
    epss_cache_patch = patch("src.threat_intelligence.epss_client.CACHE_FILE_PATH", os.path.join(tmp_storage, "epss_cache.json"))
    nvd_patch = patch("backend.app.services.ingestion_service.NVDClient.get_cve", _fake_nvd)
    epss_patch = patch("backend.app.services.ingestion_service.EPSSClient.get_batch_epss", _fake_epss)

    upload_patch.start()
    epss_cache_patch.start()
    nvd_patch.start()
    epss_patch.start()

    db_ctx = IsolatedTestDatabase(seed_demo_data=True)
    client = TestClient(app)
    tracemalloc.start()
    cpu_start = time.process_time()

    try:
        headers, admin = create_authenticated_headers(client, org_name="Perf Benchmark Org", role="ADMIN")
        org_id = admin["org_id"]

        # Seed controlled synthetic cohort: 10 assets, 200 findings, 100 SBOM components
        now_ts = time.time()
        with db_ctx.SessionLocal() as db:
            asset_ids = []
            for i in range(10):
                aid = f"ast-perf-{i:02d}"
                asset_ids.append(aid)
                db.add(
                    AssetRecord(
                        asset_id=aid,
                        org_id=org_id,
                        asset_name=f"Perf Service {i}",
                        asset_type="Server" if i % 2 == 0 else "Container",
                        environment="Production" if i < 5 else "Staging",
                        business_criticality="Critical" if i < 3 else "High",
                        criticality=0.9 if i < 3 else 0.7,
                        status="ACTIVE",
                    )
                )
            db.flush()

            sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            for idx in range(200):
                sev = sevs[idx % 4]
                db.add(
                    FindingRecord(
                        id=f"fnd-perf-{idx:04d}",
                        org_id=org_id,
                        asset_id=asset_ids[idx % len(asset_ids)],
                        cve_id=f"CVE-2024-{1000 + idx}",
                        package_name=f"pkg-{idx % 25}",
                        package_ecosystem="deb" if idx % 2 == 0 else "npm",
                        installed_version="1.0.0",
                        fixed_version="1.0.2" if idx % 3 != 0 else None,
                        scanner_source="TRIVY",
                        scanner_severity=sev,
                        cvss_score=9.5 if sev == "CRITICAL" else (7.5 if sev == "HIGH" else 5.0),
                        cvss_severity=sev,
                        ml_predicted_severity=sev,
                        epss_score=0.85 if idx % 5 == 0 else 0.12,
                        is_kev=(idx % 20 == 0),
                        contextual_risk_score=0.9 if sev == "CRITICAL" else 0.55,
                        contextual_risk_band="CRITICAL" if sev == "CRITICAL" else "MODERATE",
                        correlation_key=f"corr-perf-{idx}",
                        status="DISCOVERED" if idx % 4 != 0 else "CLOSED",
                        first_seen_at=now_ts - (idx % 30) * 86400,
                        verified_at=(now_ts - 3600) if idx % 4 == 0 else None,
                        closed_at=(now_ts - 1800) if idx % 4 == 0 else None,
                    )
                )

            job = IngestionJobRecord(
                org_id=org_id,
                asset_id=asset_ids[0],
                uploaded_by_user_id=admin["id"],
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="perf.cdx.json",
                file_hash="b" * 64,
                file_size_bytes=1024,
                processing_status="Completed",
            )
            db.add(job)
            db.flush()

            doc = SBOMDocumentRecord(
                org_id=org_id,
                asset_id=asset_ids[0],
                ingestion_job_id=job.id,
                sbom_format="CycloneDX",
                spec_version="1.5",
                document_name="perf-sbom",
                component_count=100,
            )
            db.add(doc)
            db.flush()

            for c_idx in range(100):
                db.add(
                    SBOMComponentRecord(
                        sbom_id=doc.id,
                        org_id=org_id,
                        asset_id=asset_ids[c_idx % len(asset_ids)],
                        name=f"lib-{c_idx % 20}",
                        version="2.0.0",
                        ecosystem="npm",
                        match_status="MATCHED_VULNERABLE" if c_idx % 5 == 0 else "MATCHED_CLEAN",
                    )
                )
            db.commit()

        predict_payload = {
            "cve_id": "CVE-2023-25690",
            "description": "Remote buffer overflow in HTTP request parser allows arbitrary code execution.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
        }
        analyze_payload = {**predict_payload, "epss_score": 0.72, "asset_criticality": 0.90}

        trivy_doc = json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "perf-image:latest",
                "Results": [
                    {
                        "Target": "perf-image (debian 12)",
                        "Type": "debian",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": f"CVE-2024-{5000 + j}",
                                "PkgName": f"debpkg-{j}",
                                "InstalledVersion": "1.0",
                                "FixedVersion": "1.1",
                                "Severity": "HIGH",
                                "Title": "Perf benchmark sample",
                                "Description": "Synthetic benchmark finding record.",
                            }
                            for j in range(10)
                        ],
                    }
                ],
            }
        ).encode("utf-8")

        cdx_doc = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"name": f"comp-{j}", "version": "1.2.3", "purl": f"pkg:npm/comp-{j}@1.2.3"}
                    for j in range(15)
                ],
            }
        ).encode("utf-8")

        results = [
            _measure_calls("POST /api/v1/predict (ML inference)", lambda: client.post("/api/v1/predict", json=predict_payload, headers=headers), 40),
            _measure_calls("POST /api/v1/analyze (Full AI pipeline)", lambda: client.post("/api/v1/analyze", json=analyze_payload, headers=headers), 25),
            _measure_calls("GET /api/v1/assets/paged", lambda: client.get("/api/v1/assets/paged?page=1&page_size=25", headers=headers), 30),
            _measure_calls("GET /api/v1/findings (200 cohort)", lambda: client.get("/api/v1/findings?page=1&page_size=25", headers=headers), 30),
            _measure_calls("GET /api/v1/analytics/overview (200 cohort)", lambda: client.get("/api/v1/analytics/overview", headers=headers), 20),
            _measure_calls(
                "POST /api/v1/reports/generate (PDF, 200 cohort)",
                lambda: client.post("/api/v1/reports/generate", json={"report_type": "EXECUTIVE_SECURITY_POSTURE", "export_format": "PDF"}, headers=headers),
                5,
            ),
            _measure_calls(
                "POST /api/v1/scans/trivy (10 findings)",
                lambda: client.post(
                    "/api/v1/scans/trivy",
                    headers=headers,
                    files={"file": ("perf_trivy.json", io.BytesIO(trivy_doc), "application/json")},
                ),
                5,
            ),
            _measure_calls(
                "POST /api/v1/sbom/upload (15 CycloneDX comps)",
                lambda: client.post(
                    "/api/v1/sbom/upload",
                    headers=headers,
                    files={"file": ("perf_sbom.json", io.BytesIO(cdx_doc), "application/json")},
                ),
                5,
            ),
            _measure_concurrent(
                "Concurrent Read Load (GET /api/v1/analytics/overview, 8 workers)",
                lambda: client.get("/api/v1/analytics/overview", headers=headers),
                total_requests=80,
                workers=8,
            ),
            _measure_concurrent(
                "Concurrent ML Inference Load (POST /api/v1/predict, 8 workers)",
                lambda: client.post("/api/v1/predict", json=predict_payload, headers=headers),
                total_requests=80,
                workers=8,
            ),
        ]

        cpu_seconds = round(time.process_time() - cpu_start, 3)
        current_mem_b, peak_mem_b = tracemalloc.get_traced_memory()
        summary = {
            "cohort": {"assets": 10, "findings": 200, "sbom_components": 100},
            "total_measured_requests": sum(r["requests"] for r in results),
            "process_cpu_seconds": cpu_seconds,
            "python_traced_current_mb": round(current_mem_b / (1024 * 1024), 2),
            "python_traced_peak_mb": round(peak_mem_b / (1024 * 1024), 2),
            "benchmarks": results,
        }

        out_path = os.path.join(ROOT_DIR, "reports", "phase6_perf_benchmark.json")
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        print(json.dumps(summary, indent=2))
        return summary
    finally:
        tracemalloc.stop()
        settings.RATE_LIMIT_REQUESTS = orig_rate
        db_ctx.close()
        upload_patch.stop()
        epss_cache_patch.stop()
        nvd_patch.stop()
        epss_patch.stop()
        shutil.rmtree(tmp_storage, ignore_errors=True)
        shutil.rmtree(_BOOT_TMP_UPLOADS, ignore_errors=True)


if __name__ == "__main__":
    run_benchmark()
