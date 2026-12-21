import os
import sys
import json
import gzip
import urllib.request
import time
from collections import Counter

RAW_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'raw')
os.makedirs(RAW_DATA_DIR, exist_ok=True)

YEARS = list(range(2016, 2026))

def download_nvd_feeds():
    """Download NVD CVE JSON feed files for 2016-2025 if not already present."""
    downloaded_files = []
    for year in YEARS:
        filename = f"nvdcve-1.1-{year}.json.gz"
        filepath = os.path.join(RAW_DATA_DIR, filename)
        url = f"https://nvd.nist.gov/feeds/json/cve/1.1/{filename}"
        
        if os.path.exists(filepath) and os.path.getsize(filepath) > 1000:
            print(f"[+] Found local feed: {filename} ({os.path.getsize(filepath)} bytes)")
        else:
            print(f"[-] Downloading NVD feed for {year} from {url}...")
            try:
                req = urllib.request.Request(
                    url, 
                    headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
                )
                with urllib.request.urlopen(req, timeout=60) as response, open(filepath, 'wb') as out_file:
                    out_file.write(response.read())
                print(f"[+] Successfully downloaded {filename} ({os.path.getsize(filepath)} bytes)")
            except Exception as e:
                print(f"[!] Failed to download {url}: {e}")
                # Try fallback mirror if NIST blocks automated request
                fallback_url = f"https://github.com/fkie-cad/nvd-json-data/raw/main/nvdcve-1.1-{year}.json.gz"
                print(f"[*] Trying fallback: {fallback_url}")
                try:
                    with urllib.request.urlopen(fallback_url, timeout=60) as response, open(filepath, 'wb') as out_file:
                        out_file.write(response.read())
                    print(f"[+] Successfully downloaded from fallback: {filename}")
                except Exception as e2:
                    print(f"[!] Fallback failed for {year}: {e2}")
        
        if os.path.exists(filepath) and os.path.getsize(filepath) > 1000:
            downloaded_files.append(filepath)
    return downloaded_files

def inspect_nvd_data(filepaths):
    """Parse NVD JSON records and perform dataset forensic analysis."""
    total_raw_records = 0
    cve_records = []
    
    cvss_source_counts = Counter()
    cvss_v31_severity_counts = Counter()
    yearly_stats = {}
    cwe_counts = Counter()
    vendor_counts = Counter()
    product_counts = Counter()
    
    cve_ids_seen = set()
    duplicate_cve_ids = 0
    missing_descriptions = 0
    empty_descriptions = 0
    missing_cvss_v3 = 0
    
    description_lengths = []
    
    for filepath in sorted(filepaths):
        year_str = os.path.basename(filepath).split('-')[-1].split('.')[0]
        year = int(year_str)
        print(f"[*] Inspecting {filepath}...")
        
        try:
            with gzip.open(filepath, 'rt', encoding='utf-8') as f:
                data = json.load(f)
        except Exception as e:
            print(f"[!] Error loading {filepath}: {e}")
            continue
            
        cve_items = data.get('CVE_Items', [])
        total_raw_records += len(cve_items)
        
        year_total = len(cve_items)
        year_valid_cvss31 = 0
        year_severity = Counter()
        
        for item in cve_items:
            cve_meta = item.get('cve', {})
            cve_id = cve_meta.get('CVE_data_meta', {}).get('ID', 'UNKNOWN')
            
            if cve_id in cve_ids_seen:
                duplicate_cve_ids += 1
            else:
                cve_ids_seen.add(cve_id)
                
            # Description extraction
            desc_data = cve_meta.get('description', {}).get('description_data', [])
            desc_text = ""
            for d in desc_data:
                if d.get('lang') == 'en':
                    desc_text = d.get('value', '')
                    break
            
            if not desc_text:
                missing_descriptions += 1
            elif len(desc_text.strip()) == 0:
                empty_descriptions += 1
            else:
                description_lengths.append(len(desc_text.split()))
                
            # CWE extraction
            problemtype_data = cve_meta.get('problemtype', {}).get('problemtype_data', [])
            cwe_id = "CWE-UNKNOWN"
            for pt in problemtype_data:
                for description in pt.get('description', []):
                    val = description.get('value', '')
                    if val.startswith('CWE-'):
                        cwe_id = val
                        break
            cwe_counts[cwe_id] += 1
            
            # Vendor / Product CPE extraction
            nodes = item.get('configurations', {}).get('nodes', [])
            vendors = set()
            products = set()
            for node in nodes:
                cpe_matches = node.get('cpe_match', [])
                for match in cpe_matches:
                    cpe_str = match.get('cpe23Uri', '')
                    parts = cpe_str.split(':')
                    if len(parts) >= 5:
                        vendors.add(parts[3])
                        products.add(parts[4])
            for v in vendors:
                vendor_counts[v] += 1
            for p in products:
                product_counts[p] += 1
                
            # CVSS Inspection
            impact = item.get('impact', {})
            cvss_v3 = impact.get('baseMetricV3', {})
            cvss_v2 = impact.get('baseMetricV2', {})
            
            if cvss_v3:
                cvss_data = cvss_v3.get('cvssV3', {})
                version = cvss_data.get('version', '3.0')
                severity = cvss_v3.get('severity', cvss_data.get('baseSeverity', 'UNKNOWN')).upper()
                
                cvss_source_counts['NVD_CVSS_v3'] += 1
                cvss_v31_severity_counts[severity] += 1
                year_valid_cvss31 += 1
                year_severity[severity] += 1
                
                cve_records.append({
                    'cve_id': cve_id,
                    'year': year,
                    'published_date': item.get('publishedDate', ''),
                    'cwe_id': cwe_id,
                    'severity': severity,
                    'base_score': cvss_data.get('baseScore', None),
                    'desc_words': len(desc_text.split()),
                    'desc_text': desc_text
                })
            elif cvss_v2:
                cvss_source_counts['ONLY_CVSS_v2'] += 1
                missing_cvss_v3 += 1
            else:
                cvss_source_counts['NO_CVSS'] += 1
                missing_cvss_v3 += 1
                
        yearly_stats[year] = {
            'total': year_total,
            'valid_cvss3': year_valid_cvss31,
            'severities': dict(year_severity)
        }
        
    print("\n" + "="*60)
    print("DATASET FORENSIC SUMMARY (2016-2025 NVD RAW FEEDS)")
    print("="*60)
    print(f"Total Raw CVE Items Examined: {total_raw_records}")
    print(f"Unique CVE IDs Seen: {len(cve_ids_seen)}")
    print(f"Duplicate CVE IDs Found: {duplicate_cve_ids}")
    print(f"Missing / Empty Descriptions: {missing_descriptions + empty_descriptions}")
    print(f"CVSS v3 Records Found: {len(cve_records)} ({len(cve_records)/total_raw_records*100:.2f}%)")
    print(f"Missing CVSS v3 Records: {missing_cvss_v3}")
    print("\nCVSS Source Distribution:", dict(cvss_source_counts))
    print("\nOverall Base Severity Class Distribution (CVSS v3.x):")
    for sev, count in cvss_v31_severity_counts.most_common():
        pct = (count / len(cve_records)) * 100
        print(f"  {sev:10s}: {count:7d} ({pct:5.2f}%)")
        
    print("\nYearly Breakdown:")
    for yr in sorted(yearly_stats.keys()):
        st = yearly_stats[yr]
        print(f"  {yr}: Total = {st['total']:6d} | Valid CVSSv3 = {st['valid_cvss3']:6d} | Severities = {st['severities']}")
        
    print("\nTop 10 CWE Categories:")
    for cwe, count in cwe_counts.most_common(10):
        print(f"  {cwe:15s}: {count:6d}")
        
    if description_lengths:
        avg_len = sum(description_lengths) / len(description_lengths)
        print(f"\nDescription Word Count Statistics:")
        print(f"  Min: {min(description_lengths)}, Max: {max(description_lengths)}, Avg: {avg_len:.1f} words")
        
    return cve_records, yearly_stats

if __name__ == '__main__':
    feeds = download_nvd_feeds()
    if feeds:
        inspect_nvd_data(feeds)
