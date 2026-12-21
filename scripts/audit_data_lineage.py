import os
import sys
import json
import numpy as np
from collections import Counter
from datetime import datetime

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.pipeline import load_and_clean_nvd_dataset
from src.preprocessing.encoder import assert_zero_leakage

def audit_lineage_and_dates():
    print("======================================================================")
    print("CYBERSEV-AI DATA LINEAGE & TEMPORAL BOUNDARY AUDIT")
    print("======================================================================")
    
    records, stats = load_and_clean_nvd_dataset()
    
    train_recs = [r for r in records if r['split'] == 'TRAIN']
    val_recs = [r for r in records if r['split'] == 'VAL']
    test_recs = [r for r in records if r['split'] == 'TEST']
    
    # Extract published dates
    train_dates = [datetime.fromisoformat(r['published'].replace('Z', '+00:00')) for r in train_recs]
    val_dates = [datetime.fromisoformat(r['published'].replace('Z', '+00:00')) for r in val_recs]
    test_dates = [datetime.fromisoformat(r['published'].replace('Z', '+00:00')) for r in test_recs]
    
    min_train, max_train = min(train_dates), max(train_dates)
    min_val, max_val = min(val_dates), max(val_dates)
    min_test, max_test = min(test_dates), max(test_dates)
    
    print("\n1. EXACT PUBLICATION DATE BOUNDARIES:")
    print(f"  TRAIN Partition (2016-2021): Min = {min_train.isoformat()} | Max = {max_train.isoformat()}")
    print(f"  VAL   Partition (2022)     : Min = {min_val.isoformat()} | Max = {max_val.isoformat()}")
    print(f"  TEST  Partition (2023-2025): Min = {min_test.isoformat()} | Max = {max_test.isoformat()}")
    
    # Assert Strict Temporal Ordering
    temporal_order_check1 = max_train < min_val
    temporal_order_check2 = max_val < min_test
    
    print(f"\n2. TEMPORAL BOUNDARY ASSERTION CHECKS:")
    print(f"  max(train_date) < min(val_date)  : {temporal_order_check1} (max_train={max_train.year}, min_val={min_val.year})")
    print(f"  max(val_date)   < min(test_date) : {temporal_order_check2} (max_val={max_val.year}, min_test={min_test.year})")
    assert temporal_order_check1, "Temporal Leakage Error: max_train is not strictly less than min_val!"
    assert temporal_order_check2, "Temporal Leakage Error: max_val is not strictly less than min_test!"
    print("  [+] ALL TEMPORAL ORDERING ASSERTIONS PASSED WITH ZERO LEAKAGE!")

    print("\n3. FINAL TARGET DISTRIBUTION BREAKDOWN:")
    for split_name, recs in [('TRAIN', train_recs), ('VAL', val_recs), ('TEST', test_recs)]:
        counts = Counter([r['severity'] for r in recs])
        total = len(recs)
        print(f"  {split_name:6s} ({total:5d} records):")
        for sev in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            cnt = counts[sev]
            pct = (cnt / total) * 100 if total > 0 else 0
            print(f"    - {sev:10s}: {cnt:5d} ({pct:5.2f}%)")

    return {
        'total_usable': len(records),
        'train_count': len(train_recs),
        'val_count': len(val_recs),
        'test_count': len(test_recs),
        'min_train': min_train.isoformat(),
        'max_train': max_train.isoformat(),
        'min_val': min_val.isoformat(),
        'max_val': max_val.isoformat(),
        'min_test': min_test.isoformat(),
        'max_test': max_test.isoformat(),
        'temporal_checks_passed': True
    }

if __name__ == '__main__':
    audit_lineage_and_dates()
