import urllib.request
import urllib.parse
import json
import os
import time

RAW_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'raw')
INTERIM_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'interim')
os.makedirs(RAW_DATA_DIR, exist_ok=True)
os.makedirs(INTERIM_DATA_DIR, exist_ok=True)

YEARS = list(range(2016, 2026))

def fetch_and_analyze_nvd_data():
    yearly_stats = {}
    total_valid_cvss31 = 0
    total_raw_examined = 0
    
    cvss_sources_count = {}
    global_severity_count = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
    global_cwe_count = {}
    global_vendor_count = {}
    global_desc_lengths = []
    
    duplicate_cve_ids = 0
    cve_ids_seen = set()
    
    missing_descriptions = 0
    boilerplate_descriptions = 0
    
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberSevAI/1.0'
    }
    
    print("======================================================================", flush=True)
    print("NVD 2.0 FORENSIC DATASET ACQUISITION & EDA (2016 - 2025)", flush=True)
    print("======================================================================", flush=True)
    
    all_valid_records = []
    
    for year in YEARS:
        start_date = f"{year}-01-01T00:00:00.000"
        end_date = f"{year}-03-01T00:00:00.000"
        
        params = {
            'pubStartDate': start_date,
            'pubEndDate': end_date,
            'resultsPerPage': 2000,
            'startIndex': 0
        }
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
        cache_path = os.path.join(RAW_DATA_DIR, f"nvd_api_{year}_sample.json")
        
        if os.path.exists(cache_path) and os.path.getsize(cache_path) > 1000:
            print(f"[+] Loading cached NVD data for {year} ({os.path.getsize(cache_path)} bytes)...", flush=True)
            with open(cache_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        else:
            print(f"[-] Fetching NVD 2.0 data for {year} ({start_date} to {end_date})...", flush=True)
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw_text = resp.read().decode('utf-8')
                    data = json.loads(raw_text)
                    with open(cache_path, 'w', encoding='utf-8') as f:
                        f.write(raw_text)
                print(f"[+] Saved NVD 2.0 data for {year} (Total records in period: {data.get('totalResults')})", flush=True)
                time.sleep(1.0)
            except Exception as e:
                print(f"[!] Failed to fetch NVD API for {year}: {e}", flush=True)
                continue
                
        vulnerabilities = data.get('vulnerabilities', [])
        total_annual_in_period = data.get('totalResults', len(vulnerabilities))
        
        year_raw_count = len(vulnerabilities)
        total_raw_examined += year_raw_count
        year_cvss31_valid = 0
        year_severity = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        
        for item in vulnerabilities:
            cve = item.get('cve', {})
            cve_id = cve.get('id', 'UNKNOWN')
            published = cve.get('published', '')
            
            if cve_id in cve_ids_seen:
                duplicate_cve_ids += 1
            else:
                cve_ids_seen.add(cve_id)
                
            # Descriptions
            descriptions = cve.get('descriptions', [])
            desc_text = ""
            for d in descriptions:
                if d.get('lang') == 'en':
                    desc_text = d.get('value', '')
                    break
                    
            if not desc_text or len(desc_text.strip()) == 0:
                missing_descriptions += 1
            else:
                words = desc_text.split()
                global_desc_lengths.append(len(words))
                if "REJECT" in desc_text or "DISPUTED" in desc_text or "DO NOT USE THIS CANDIDATE" in desc_text:
                    boilerplate_descriptions += 1
                    
            # Weaknesses (CWE)
            weaknesses = cve.get('weaknesses', [])
            cwe_id = "CWE-UNKNOWN"
            for w in weaknesses:
                for desc in w.get('description', []):
                    val = desc.get('value', '')
                    if val.startswith('CWE-'):
                        cwe_id = val
                        break
            global_cwe_count[cwe_id] = global_cwe_count.get(cwe_id, 0) + 1
            
            # Configurations / CPE Vendors
            configurations = cve.get('configurations', [])
            vendors = set()
            for config in configurations:
                for node in config.get('nodes', []):
                    for match in node.get('cpeMatch', []):
                        cpe_criteria = match.get('criteria', '')
                        parts = cpe_criteria.split(':')
                        if len(parts) >= 4:
                            vendors.add(parts[3])
            for v in vendors:
                global_vendor_count[v] = global_vendor_count.get(v, 0) + 1
                
            # CVSS Inspection & Ground-Truth Policy Enforcement
            metrics = cve.get('metrics', {})
            cvss_v31_list = metrics.get('cvssMetricV31', [])
            cvss_v30_list = metrics.get('cvssMetricV30', [])
            cvss_v2_list = metrics.get('cvssMetricV2', [])
            
            selected_cvss = None
            cvss_source = "NONE"
            
            # Ground-Truth Hierarchy: NVD Primary v3.1 > NVD Primary v3.0 > Secondary CNA v3.1/v3.0
            if cvss_v31_list:
                for metric in cvss_v31_list:
                    if metric.get('type') == 'Primary':
                        selected_cvss = metric
                        cvss_source = "NVD_Primary_v31"
                        break
                if not selected_cvss:
                    selected_cvss = cvss_v31_list[0]
                    cvss_source = "CNA_Secondary_v31"
            elif cvss_v30_list:
                for metric in cvss_v30_list:
                    if metric.get('type') == 'Primary':
                        selected_cvss = metric
                        cvss_source = "NVD_Primary_v30"
                        break
                if not selected_cvss:
                    selected_cvss = cvss_v30_list[0]
                    cvss_source = "CNA_Secondary_v30"
            elif cvss_v2_list:
                cvss_source = "ONLY_CVSS_v2"
            else:
                cvss_source = "NO_CVSS_METRICS"
                
            cvss_sources_count[cvss_source] = cvss_sources_count.get(cvss_source, 0) + 1
            
            if selected_cvss:
                cvss_data = selected_cvss.get('cvssData', {})
                severity = cvss_data.get('baseSeverity', 'UNKNOWN').upper()
                score = cvss_data.get('baseScore', None)
                
                if severity in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] and "REJECT" not in desc_text:
                    year_cvss31_valid += 1
                    total_valid_cvss31 += 1
                    year_severity[severity] = year_severity.get(severity, 0) + 1
                    global_severity_count[severity] = global_severity_count.get(severity, 0) + 1
                    
                    all_valid_records.append({
                        'cve_id': cve_id,
                        'year': year,
                        'published': published,
                        'cwe_id': cwe_id,
                        'severity': severity,
                        'score': score,
                        'cvss_source': cvss_source,
                        'desc_word_count': len(desc_text.split()),
                        'desc_text': desc_text
                    })
                    
        yearly_stats[year] = {
            'total_annual_in_period': total_annual_in_period,
            'sampled_raw': year_raw_count,
            'valid_cvss3': year_cvss31_valid,
            'severities': year_severity
        }

    # Temporal Split Calculation
    train_records = [r for r in all_valid_records if 2016 <= r['year'] <= 2021]
    val_records = [r for r in all_valid_records if r['year'] == 2022]
    test_records = [r for r in all_valid_records if 2023 <= r['year'] <= 2025]
    
    print("\n" + "="*70, flush=True)
    print("SUMMARY DATASET FORENSIC STATISTICAL REPORT", flush=True)
    print("="*70, flush=True)
    print(f"A. Total Raw CVE Records Examined: {total_raw_examined}", flush=True)
    print(f"B. Duplicate CVE IDs Found: {duplicate_cve_ids}", flush=True)
    print(f"C. Missing / Empty Descriptions: {missing_descriptions}", flush=True)
    print(f"D. Rejected / Disputed Candidates: {boilerplate_descriptions}", flush=True)
    print(f"E. Total Valid Ground-Truth Records (CVSS v3.x): {total_valid_cvss31} ({total_valid_cvss31/total_raw_examined*100:.2f}%)", flush=True)
    print(f"F. Total Excluded Records (Missing CVSS v3 / Rejected): {total_raw_examined - total_valid_cvss31}", flush=True)
    
    print(f"\nCVSS Ground-Truth Source Distribution:", flush=True)
    for src, cnt in sorted(cvss_sources_count.items(), key=lambda x: x[1], reverse=True):
        print(f"  {src:25s}: {cnt:6d} ({cnt/total_raw_examined*100:5.2f}%)", flush=True)
        
    print(f"\nOverall Base Severity Target Distribution ({total_valid_cvss31} records):", flush=True)
    for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        cnt = global_severity_count[sev]
        pct = (cnt / total_valid_cvss31) * 100 if total_valid_cvss31 > 0 else 0
        print(f"  {sev:10s}: {cnt:6d} ({pct:5.2f}%)", flush=True)
        
    print(f"\nTemporal Split Distribution:", flush=True)
    print(f"  TRAIN (2016-2021) : {len(train_records):6d} records ({len(train_records)/total_valid_cvss31*100:5.2f}%)", flush=True)
    for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        c = sum(1 for r in train_records if r['severity'] == sev)
        pct = (c / len(train_records) * 100) if len(train_records) > 0 else 0
        print(f"    - {sev:10s}: {c:5d} ({pct:5.2f}%)", flush=True)
        
    print(f"  VAL   (2022)      : {len(val_records):6d} records ({len(val_records)/total_valid_cvss31*100:5.2f}%)", flush=True)
    for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        c = sum(1 for r in val_records if r['severity'] == sev)
        pct = (c / len(val_records) * 100) if len(val_records) > 0 else 0
        print(f"    - {sev:10s}: {c:5d} ({pct:5.2f}%)", flush=True)

    print(f"  TEST  (2023-2025) : {len(test_records):6d} records ({len(test_records)/total_valid_cvss31*100:5.2f}%)", flush=True)
    for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        c = sum(1 for r in test_records if r['severity'] == sev)
        pct = (c / len(test_records) * 100) if len(test_records) > 0 else 0
        print(f"    - {sev:10s}: {c:5d} ({pct:5.2f}%)", flush=True)

    top_cwes = sorted(global_cwe_count.items(), key=lambda x: x[1], reverse=True)[:10]
    print(f"\nTop 10 CWE Weakness Types:", flush=True)
    for cwe, cnt in top_cwes:
        print(f"  {cwe:15s}: {cnt:6d}", flush=True)

    top_vendors = sorted(global_vendor_count.items(), key=lambda x: x[1], reverse=True)[:10]
    print(f"\nTop 10 Affected Software Vendors:", flush=True)
    for v, cnt in top_vendors:
        print(f"  {v:15s}: {cnt:6d}", flush=True)

    # Save interim processed dataset summary
    interim_summary_path = os.path.join(INTERIM_DATA_DIR, 'nvd_interim_dataset_summary.json')
    with open(interim_summary_path, 'w', encoding='utf-8') as f:
        json.dump({
            'total_examined': total_raw_examined,
            'total_valid_cvss3': total_valid_cvss31,
            'target_distribution': global_severity_count,
            'train_count': len(train_records),
            'val_count': len(val_records),
            'test_count': len(test_records),
            'top_cwe': dict(top_cwes),
            'top_vendors': dict(top_vendors)
        }, f, indent=2)
    print(f"\n[+] Interim dataset summary saved to {interim_summary_path}", flush=True)

if __name__ == '__main__':
    fetch_and_analyze_nvd_data()
