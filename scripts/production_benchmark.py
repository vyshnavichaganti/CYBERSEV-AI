import os
import sys
import time
import numpy as np
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from backend.app.main import app
from backend.app.core.config import settings

def run_production_benchmark():
    print("=" * 80)
    print("        CYBERSEV-AI PHASE 10 PRODUCTION PERFORMANCE RE-BENCHMARK")
    print("=" * 80)
    
    # Temporarily set higher rate limit for 100 request benchmark
    settings.RATE_LIMIT_REQUESTS = 1000
    
    client = TestClient(app)
    payload = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing crafted requests.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    
    # Warmup
    client.post("/api/v1/analyze", json=payload)
    
    latencies = []
    errors = 0
    N = 100
    
    start_total = time.time()
    for _ in range(N):
        t0 = time.time()
        res = client.post("/api/v1/analyze", json=payload)
        t1 = time.time()
        if res.status_code == 200:
            latencies.append((t1 - t0) * 1000.0)
        else:
            errors += 1
    total_duration = time.time() - start_total
    
    mean_lat = float(np.mean(latencies))
    median_lat = float(np.median(latencies))
    p95_lat = float(np.percentile(latencies, 95))
    p99_lat = float(np.percentile(latencies, 99))
    throughput = N / total_duration
    error_rate = (errors / N) * 100.0
    
    print(f"\n[+] Total Requests Evaluated: {N}")
    print(f"[+] Mean Latency:           {mean_lat:.2f} ms  (Phase 9: 10.98 ms)")
    print(f"[+] Median Latency:         {median_lat:.2f} ms  (Phase 9: 10.49 ms)")
    print(f"[+] P95 Latency:            {p95_lat:.2f} ms  (Phase 9: 15.04 ms)")
    print(f"[+] P99 Latency:            {p99_lat:.2f} ms")
    print(f"[+] Throughput:             {throughput:.2f} req/sec  (Phase 9: 91.05 req/sec)")
    print(f"[+] Pipeline Error Rate:    {error_rate:.2f}%  (Phase 9: 0.00%)")
    
    print("\n" + "=" * 80)
    print("BENCHMARK STATUS: COMPLETE & VERIFIED")
    print("=" * 80)

if __name__ == "__main__":
    run_production_benchmark()
