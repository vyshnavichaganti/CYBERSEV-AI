import os
import json
import gzip
import numpy as np
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder
from typing import Dict, Any, Tuple, List

from src.preprocessing.text_cleaner import normalize_minimal
from src.preprocessing.encoder import encode_target, assert_zero_leakage, TARGET_MAP

RAW_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'raw')
INTERIM_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'interim')
PROCESSED_DATA_DIR = os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'processed')
os.makedirs(PROCESSED_DATA_DIR, exist_ok=True)

YEARS = list(range(2016, 2026))

def load_and_clean_nvd_dataset() -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Loads NVD JSON samples for 2016-2025, applies CVSS v3.1 Ground-Truth Policy,
    purges cross-split duplicate text descriptions, and returns clean record dicts.
    """
    raw_records = []
    total_raw_count = 0
    excluded_count = 0
    seen_cve_ids = set()
    
    for year in YEARS:
        cache_path = os.path.join(RAW_DATA_DIR, f"nvd_api_{year}_sample.json")
        if not os.path.exists(cache_path):
            continue
        with open(cache_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        vulnerabilities = data.get('vulnerabilities', [])
        total_raw_count += len(vulnerabilities)
        
        for item in vulnerabilities:
            cve = item.get('cve', {})
            cve_id = cve.get('id', 'UNKNOWN')
            published = cve.get('published', '')
            vuln_status = cve.get('vulnStatus', '')
            
            if cve_id in seen_cve_ids:
                continue
            seen_cve_ids.add(cve_id)
            
            # Extract description
            desc_text = ""
            for d in cve.get('descriptions', []):
                if d.get('lang') == 'en':
                    desc_text = d.get('value', '')
                    break
                    
            if not desc_text or len(desc_text.strip()) == 0 or "REJECT" in desc_text or "DISPUTED" in desc_text:
                excluded_count += 1
                continue
                
            # Extract CVSS v3.1 Ground Truth strictly
            metrics = cve.get('metrics', {})
            v31_list = metrics.get('cvssMetricV31', [])
            
            selected_v31 = None
            gt_source = "NONE"
            
            if v31_list:
                primary = [m for m in v31_list if m.get('type') == 'Primary']
                if primary:
                    selected_v31 = primary[0]
                    gt_source = "NVD_Primary_v31"
                else:
                    selected_v31 = v31_list[0]
                    gt_source = "CNA_Secondary_v31"
                    
            if not selected_v31:
                excluded_count += 1
                continue
                
            cvss_data = selected_v31.get('cvssData', {})
            severity = cvss_data.get('baseSeverity', 'UNKNOWN').upper()
            
            if severity not in TARGET_MAP:
                excluded_count += 1
                continue
                
            # CPE Vendors / Products Context
            vendors = []
            products = []
            for config in cve.get('configurations', []):
                for node in config.get('nodes', []):
                    for match in node.get('cpeMatch', []):
                        parts = match.get('criteria', '').split(':')
                        if len(parts) >= 5:
                            vendors.append(parts[3].lower())
                            products.append(parts[4].lower())
                            
            cpe_vendor = vendors[0] if vendors else 'unknown_vendor'
            cpe_product = products[0] if products else 'unknown_product'
            
            split_label = 'TRAIN' if 2016 <= year <= 2021 else ('VAL' if year == 2022 else 'TEST')
            
            raw_records.append({
                'cve_id': cve_id,
                'year': year,
                'published': published,
                'split': split_label,
                'severity': severity,
                'cpe_vendor': cpe_vendor,
                'cpe_product': cpe_product,
                'desc_raw': desc_text,
                'desc_clean': normalize_minimal(desc_text)
            })
            
    # Apply Cross-Split Deduplication Protocol
    # Retain identical description texts strictly in earliest split (TRAIN), purge from VAL & TEST
    train_texts = set(r['desc_clean'] for r in raw_records if r['split'] == 'TRAIN')
    val_texts = set(r['desc_clean'] for r in raw_records if r['split'] == 'VAL')
    
    purged_records = []
    purged_count = 0
    for r in raw_records:
        if r['split'] == 'VAL' and r['desc_clean'] in train_texts:
            purged_count += 1
            continue
        if r['split'] == 'TEST' and (r['desc_clean'] in train_texts or r['desc_clean'] in val_texts):
            purged_count += 1
            continue
        purged_records.append(r)
        
    stats = {
        'total_raw_examined': total_raw_count,
        'total_excluded': excluded_count,
        'purged_cross_split_duplicates': purged_count,
        'final_usable_count': len(purged_records)
    }
    
    return purged_records, stats

def build_feature_artifacts() -> Dict[str, Any]:
    """
    Main pipeline entry point that builds model-ready feature matrices and serializes artifacts.
    Enforces Train-Only fitting.
    """
    records, stats = load_and_clean_nvd_dataset()
    
    train_recs = [r for r in records if r['split'] == 'TRAIN']
    val_recs = [r for r in records if r['split'] == 'VAL']
    test_recs = [r for r in records if r['split'] == 'TEST']
    
    print(f"[+] Cleaned Dataset Split Counts:")
    print(f"    TRAIN : {len(train_recs)}")
    print(f"    VAL   : {len(val_recs)}")
    print(f"    TEST  : {len(test_recs)}")
    
    # Target Encoding
    y_train = encode_target([r['severity'] for r in train_recs])
    y_val = encode_target([r['severity'] for r in val_recs])
    y_test = encode_target([r['severity'] for r in test_recs])
    
    # Text Extraction
    train_texts = [r['desc_clean'] for r in train_recs]
    val_texts = [r['desc_clean'] for r in val_recs]
    test_texts = [r['desc_clean'] for r in test_recs]
    
    # -------------------------------------------------------------------------
    # FEATURE CONFIGURATION A: Word TF-IDF (1-2 n-grams)
    # -------------------------------------------------------------------------
    print("\n[*] Building Feature Configuration A (Word TF-IDF 1-2 grams)...")
    word_vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=3,
        max_df=0.90,
        sublinear_tf=True,
        max_features=10000
    )
    # FIT ONLY ON TRAIN
    X_train_word = word_vectorizer.fit_transform(train_texts)
    X_val_word = word_vectorizer.transform(val_texts)
    X_test_word = word_vectorizer.transform(test_texts)
    
    # -------------------------------------------------------------------------
    # FEATURE CONFIGURATION B: Character n-grams (3-5 grams)
    # -------------------------------------------------------------------------
    print("[*] Building Feature Configuration B (Char TF-IDF 3-5 grams)...")
    char_vectorizer = TfidfVectorizer(
        ngram_range=(3, 5),
        analyzer='char',
        min_df=5,
        max_df=0.90,
        sublinear_tf=True,
        max_features=15000
    )
    # FIT ONLY ON TRAIN
    X_train_char = char_vectorizer.fit_transform(train_texts)
    X_val_char = char_vectorizer.transform(val_texts)
    X_test_char = char_vectorizer.transform(test_texts)
    
    # -------------------------------------------------------------------------
    # STRUCTURED FEATURES: CPE Vendor & Product One-Hot Encoding
    # -------------------------------------------------------------------------
    print("[*] Encoding Structured CPE Vendor & Product Features...")
    train_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in train_recs]
    val_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in val_recs]
    test_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in test_recs]
    
    cpe_encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=True, min_frequency=5)
    # FIT ONLY ON TRAIN
    X_train_cpe = cpe_encoder.fit_transform(train_cpe)
    X_val_cpe = cpe_encoder.transform(val_cpe)
    X_test_cpe = cpe_encoder.transform(test_cpe)
    
    # -------------------------------------------------------------------------
    # FEATURE CONFIGURATION C: Word TF-IDF + Structured CPE
    # -------------------------------------------------------------------------
    print("[*] Combining Feature Configuration C (Word TF-IDF + CPE)...")
    X_train_combined = sparse.hstack([X_train_word, X_train_cpe], format='csr')
    X_val_combined = sparse.hstack([X_val_word, X_val_cpe], format='csr')
    X_test_combined = sparse.hstack([X_test_word, X_test_cpe], format='csr')
    
    # Leakage Assertion Check
    feature_names = list(word_vectorizer.get_feature_names_out()) + list(cpe_encoder.get_feature_names_out())
    assert_zero_leakage(feature_names)
    print("[+] Zero Target Leakage Assertion Passed!")
    
    # -------------------------------------------------------------------------
    # SERIALIZATION TO DATA/PROCESSED/
    # -------------------------------------------------------------------------
    print("\n[*] Serializing Processed Feature Artifacts...")
    
    # Target arrays
    np.save(os.path.join(PROCESSED_DATA_DIR, 'y_train.npy'), y_train)
    np.save(os.path.join(PROCESSED_DATA_DIR, 'y_val.npy'), y_val)
    np.save(os.path.join(PROCESSED_DATA_DIR, 'y_test.npy'), y_test)
    
    # Config A: Word TF-IDF
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_train_word_tfidf.npz'), X_train_word)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_val_word_tfidf.npz'), X_val_word)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_test_word_tfidf.npz'), X_test_word)
    
    # Config B: Char TF-IDF
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_train_char_tfidf.npz'), X_train_char)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_val_char_tfidf.npz'), X_val_char)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_test_char_tfidf.npz'), X_test_char)

    # Config C: Combined Text + Structured CPE
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_train_combined.npz'), X_train_combined)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_val_combined.npz'), X_val_combined)
    sparse.save_npz(os.path.join(PROCESSED_DATA_DIR, 'X_test_combined.npz'), X_test_combined)

    # Manifest creation
    manifest = {
        'source_dataset': 'NVD API 2.0 Historical CVSS v3.1 Feeds',
        'pipeline_version': '1.0.0',
        'target_mapping': TARGET_MAP,
        'records': {
            'total_usable': len(records),
            'train_count': len(train_recs),
            'val_count': len(val_recs),
            'test_count': len(test_recs)
        },
        'feature_dimensions': {
            'config_A_word_tfidf': X_train_word.shape[1],
            'config_B_char_tfidf': X_train_char.shape[1],
            'cpe_structured_features': X_train_cpe.shape[1],
            'config_C_combined': X_train_combined.shape[1]
        },
        'train_fitting_enforced': True,
        'target_leakage_checks_passed': True
    }
    
    manifest_path = os.path.join(PROCESSED_DATA_DIR, 'manifest.json')
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
        
    print(f"[+] Dataset manifest successfully saved to {manifest_path}")
    return manifest

if __name__ == '__main__':
    build_feature_artifacts()
