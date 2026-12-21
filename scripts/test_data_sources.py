import urllib.request
import json
import os

def test_sources():
    print("Testing NVD API 2.0...")
    url_api = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=10&startIndex=0"
    try:
        req = urllib.request.Request(url_api, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            print(f"[+] NVD API 2.0 SUCCESS! Total results: {data.get('totalResults')}")
            vulnerabilities = data.get('vulnerabilities', [])
            if vulnerabilities:
                sample_cve = vulnerabilities[0].get('cve', {})
                print(f"Sample CVE ID: {sample_cve.get('id')}")
                metrics = sample_cve.get('metrics', {})
                print(f"Metrics keys: {list(metrics.keys())}")
    except Exception as e:
        print(f"[!] NVD API 2.0 failed: {e}")

    print("\nTesting FKIE NVD JSON Data Feeds mirror...")
    url_fkie = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-2023/CVE-2023-38606.json"
    try:
        req = urllib.request.Request(url_fkie, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            print(f"[+] FKIE Mirror SUCCESS! Sample record ID: {data.get('id') or data.get('cve', {}).get('id')}")
    except Exception as e:
        print(f"[!] FKIE mirror test failed: {e}")

    print("\nTesting EPSS current feed...")
    url_epss = "https://epss.cyentia.com/epssdata-current.csv.gz"
    try:
        req = urllib.request.Request(url_epss, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            content = resp.read()
            print(f"[+] EPSS Feed SUCCESS! Received {len(content)} bytes")
    except Exception as e:
        print(f"[!] EPSS feed failed: {e}")

    print("\nTesting CISA KEV feed...")
    url_kev = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        req = urllib.request.Request(url_kev, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            print(f"[+] CISA KEV Feed SUCCESS! Total catalog items: {len(data.get('vulnerabilities', []))}")
    except Exception as e:
        print(f"[!] CISA KEV feed failed: {e}")

if __name__ == '__main__':
    test_sources()
