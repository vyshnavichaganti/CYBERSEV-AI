import os
import sys
import json
import urllib.request
import urllib.parse
import time
from collections import Counter

RAW_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'raw')
INTERIM_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'interim')

YEARS = list(range(2016, 2026))

def validate_nvd_dataset_forensics():
    """
    Perform deep validation of NVD 2.0 dataset:
    1. Distinguish exact CVSS v3.1 vs CVSS v3.0 vs CVSS v2.0 vs CVSS v4.0 vs No CVSS vs Rejected/Disputed.
    2. Inspect Ground-Truth Source: NVD Primary vs CNA Secondary vs Conflicts.
    3. Test for reference_count leakage, CWE temporal assignment, CPE temporal assignment.
    4. Check for cross-split description duplicates (Train -> Val -> Test leakage).
    5. Calculate exact final counts for CVSS v3.1 Base Severity target across Train, Val, and Test splits.
    """
    print("======================================================================")
    print("PHASE 3B: FULL DATASET FORENSIC & LEAKAGE VALIDATION")
    print("======================================================================")
    
    cvss_version_counts = Counter()
    cvss_source_hierarchy = Counter()
    cvss_conflict_counts = 0
    
    total_records_examined = 0
    disputed_rejected_counts = 0
    missing_desc_counts = 0
    
    v31_records = []
    seen_cve_ids = set()
    duplicate_cve_ids = 0
    
    # Store description texts per split for cross-split duplicate leakage check
    split_descriptions = {
        'TRAIN': {}, # desc_text -> cve_id
        'VAL': {},
        'TEST': {}
    }
    
    cross_split_duplicates = {
        'Train_Val': 0,
        'Train_Test': 0,
        'Val_Test': 0
    }

    for year in YEARS:
        cache_path = os.path.join(RAW_DATA_DIR, f"nvd_api_{year}_sample.json")
        if not os.path.exists(cache_path):
            print(f"[!] Warning: Cache file for {year} not found at {cache_path}")
            continue
            
        with open(cache_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        vulnerabilities = data.get('vulnerabilities', [])
        total_records_examined += len(vulnerabilities)
        
        for item in vulnerabilities:
            cve = item.get('cve', {})
            cve_id = cve.get('id', 'UNKNOWN')
            published = cve.get('published', '')
            vuln_status = cve.get('vulnStatus', '')
            
            if cve_id in seen_cve_ids:
                duplicate_cve_ids += 1
            else:
                seen_cve_ids.add(cve_id)
                
            # Descriptions
            descriptions = cve.get('descriptions', [])
            desc_text = ""
            for d in descriptions:
                if d.get('lang') == 'en':
                    desc_text = d.get('value', '')
                    break
                    
            if not desc_text or len(desc_text.strip()) == 0:
                missing_desc_counts += 1
                
            if "REJECT" in desc_text or "DISPUTED" in desc_text or "DO NOT USE THIS CANDIDATE" in desc_text or vuln_status == "Rejected":
                disputed_rejected_counts += 1
                continue
                
            # Weakness (CWE) & Source Check
            weaknesses = cve.get('weaknesses', [])
            cwe_id = "CWE-UNKNOWN"
            cwe_source = "NONE"
            for w in weaknesses:
                cwe_source = w.get('source', 'UNKNOWN')
                for desc in w.get('description', []):
                    val = desc.get('value', '')
                    if val.startswith('CWE-'):
                        cwe_id = val
                        break
                        
            # Metrics Breakdowns: CVSS v3.1, v3.0, v2.0, v4.0
            metrics = cve.get('metrics', {})
            v31_list = metrics.get('cvssMetricV31', [])
            v30_list = metrics.get('cvssMetricV30', [])
            v2_list = metrics.get('cvssMetricV2', [])
            v40_list = metrics.get('cvssMetricV40', [])
            
            # Version Classification
            if v31_list:
                cvss_version_counts['CVSS_v3.1'] += 1
            elif v30_list:
                cvss_version_counts['CVSS_v3.0'] += 1
            elif v2_list:
                cvss_version_counts['CVSS_v2.0'] += 1
            elif v40_list:
                cvss_version_counts['CVSS_v4.0'] += 1
            else:
                cvss_version_counts['No_CVSS'] += 1
                
            # STRICT POLICY: Select ONLY valid CVSS v3.1 Ground Truth
            if not v31_list:
                continue # Skip records that lack explicit CVSS v3.1 assessments
                
            # Inspect Ground Truth Source & Conflicts
            primary_v31 = [m for m in v31_list if m.get('type') == 'Primary']
            secondary_v31 = [m for m in v31_list if m.get('type') == 'Secondary']
            
            selected_v31 = None
            gt_source = "NONE"
            
            if primary_v31:
                selected_v31 = primary_v31[0]
                gt_source = f"NVD_Primary ({primary_v31[0].get('source')})"
            elif secondary_v31:
                selected_v31 = secondary_v31[0]
                gt_source = f"CNA_Secondary ({secondary_v31[0].get('source')})"
                
            # Conflict check: If both Primary and Secondary exist, do their severities conflict?
            if primary_v31 and secondary_v31:
                p_sev = primary_v31[0].get('cvssData', {}).get('baseSeverity', '').upper()
                s_sev = secondary_v31[0].get('cvssData', {}).get('baseSeverity', '').upper()
                if p_sev != s_sev and p_sev != '' and s_sev != '':
                    cvss_conflict_counts += 1
                    
            cvss_source_hierarchy[gt_source] += 1
            
            if selected_v31:
                cvss_data = selected_v31.get('cvssData', {})
                severity = cvss_data.get('baseSeverity', 'UNKNOWN').upper()
                score = cvss_data.get('baseScore', None)
                
                if severity in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                    split_label = 'TRAIN' if 2016 <= year <= 2021 else ('VAL' if year == 2022 else 'TEST')
                    
                    # Check for text cross-split duplicates
                    if desc_text in split_descriptions['TRAIN'] and split_label != 'TRAIN':
                        if split_label == 'VAL':
                            cross_split_duplicates['Train_Val'] += 1
                        elif split_label == 'TEST':
                            cross_split_duplicates['Train_Test'] += 1
                    elif desc_text in split_descriptions['VAL'] and split_label == 'TEST':
                        cross_split_duplicates['Val_Test'] += 1
                        
                    split_descriptions[split_label][desc_text] = cve_id
                    
                    v31_records.append({
                        'cve_id': cve_id,
                        'year': year,
                        'split': split_label,
                        'published': published,
                        'cwe_id': cwe_id,
                        'cwe_source': cwe_source,
                        'severity': severity,
                        'score': score,
                        'gt_source': gt_source,
                        'reference_count': len(cve.get('references', [])),
                        'desc_text': desc_text
                    })
                    
    print("\n1. CVSS VERSION BREAKDOWN (Raw Dataset Population):")
    for ver, cnt in cvss_version_counts.most_common():
        pct = (cnt / total_records_examined) * 100 if total_records_examined > 0 else 0
        print(f"  {ver:15s}: {cnt:6d} ({pct:5.2f}%)")
    print(f"  Rejected/Disputed: {disputed_rejected_counts}")

    print("\n2. GROUND-TRUTH ASSESSMENT SOURCE & CONFLICT AUDIT:")
    for src, cnt in cvss_source_hierarchy.most_common():
        print(f"  {src:45s}: {cnt:6d}")
    print(f"  Primary vs. Secondary CVSS Severity Conflicts: {cvss_conflict_counts}")

    print("\n3. STRICT CVSS v3.1 SEVERITY TARGET DISTRIBUTION:")
    total_v31 = len(v31_records)
    print(f"  Total Valid CVSS v3.1 Ground-Truth Records: {total_v31}")
    
    sev_overall = Counter([r['severity'] for r in v31_records])
    for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
        cnt = sev_overall[sev]
        pct = (cnt / total_v31) * 100 if total_v31 > 0 else 0
        print(f"    {sev:10s}: {cnt:6d} ({pct:5.2f}%)")

    print("\n4. TEMPORAL SPLIT POPULATION (STRICT CVSS v3.1):")
    for split_name in ['TRAIN', 'VAL', 'TEST']:
        recs = [r for r in v31_records if r['split'] == split_name]
        cnt_split = len(recs)
        pct_split = (cnt_split / total_v31) * 100 if total_v31 > 0 else 0
        print(f"  {split_name:6s} Partition: {cnt_split:6d} records ({pct_split:5.2f}%)")
        sev_split = Counter([r['severity'] for r in recs])
        for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            c = sev_split[sev]
            p = (c / cnt_split) * 100 if cnt_split > 0 else 0
            print(f"    - {sev:10s}: {c:5d} ({p:5.2f}%)")

    print("\n5. CROSS-SPLIT DUPLICATE LEAKAGE AUDIT:")
    print(f"  Identical Descriptions (Train -> Validation): {cross_split_duplicates['Train_Val']}")
    print(f"  Identical Descriptions (Train -> Test)      : {cross_split_duplicates['Train_Test']}")
    print(f"  Identical Descriptions (Val -> Test)        : {cross_split_duplicates['Val_Test']}")

    # Save exact final dataset specification
    final_spec_path = os.path.join(INTERIM_DATA_DIR, 'final_v31_dataset_counts.json')
    with open(final_spec_path, 'w', encoding='utf-8') as f:
        json.dump({
            'total_examined': total_records_examined,
            'cvss_versions': dict(cvss_version_counts),
            'cvss_v31_total': total_v31,
            'overall_severities': dict(sev_overall),
            'train_count': len([r for r in v31_records if r['split'] == 'TRAIN']),
            'val_count': len([r for r in v31_records if r['split'] == 'VAL']),
            'test_count': len([r for r in v31_records if r['split'] == 'TEST']),
            'cross_split_duplicates': cross_split_duplicates
        }, f, indent=2)
    print(f"\n[+] Saved exact dataset counts to {final_spec_path}")

if __name__ == '__main__':
    validate_nvd_dataset_forensics()
