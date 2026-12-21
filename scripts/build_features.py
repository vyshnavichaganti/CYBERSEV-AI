import os
import sys
import json
import matplotlib.pyplot as plt
import numpy as np
from collections import Counter

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.pipeline import build_feature_artifacts, load_and_clean_nvd_dataset
from src.preprocessing.encoder import TARGET_MAP, REVERSE_TARGET_MAP

FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'reports', 'figures'))
os.makedirs(FIGURES_DIR, exist_ok=True)

def generate_eda_figures(records):
    """Generates informative EDA figures in reports/figures/."""
    print("[*] Generating Data Visualization Figures in reports/figures/...")
    
    # Figure 1: Severity Distribution Across Splits
    severities_by_split = {'TRAIN': Counter(), 'VAL': Counter(), 'TEST': Counter()}
    for r in records:
        severities_by_split[r['split']][r['severity']] += 1
        
    categories = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    x = np.arange(len(categories))
    width = 0.25
    
    train_counts = [severities_by_split['TRAIN'][cat] for cat in categories]
    val_counts = [severities_by_split['VAL'][cat] for cat in categories]
    test_counts = [severities_by_split['TEST'][cat] for cat in categories]
    
    plt.figure(figsize=(9, 5))
    plt.bar(x - width, train_counts, width, label='Train (2016-2021)', color='#2b5c8f')
    plt.bar(x, val_counts, width, label='Val (2022)', color='#d95f02')
    plt.bar(x + width, test_counts, width, label='Test (2023-2025)', color='#7570b3')
    
    plt.title('CYBERSEV-AI: CVSS v3.1 Target Severity Distribution Across Temporal Splits')
    plt.xlabel('Base Severity Class')
    plt.ylabel('Record Count')
    plt.xticks(x, categories)
    plt.legend()
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(FIGURES_DIR, '01_severity_distribution_splits.png'), dpi=300)
    plt.close()
    
    # Figure 2: Description Length Distribution by Class
    desc_lens_by_class = {cat: [] for cat in categories}
    for r in records:
        desc_lens_by_class[r['severity']].append(len(r['desc_clean'].split()))
        
    plt.figure(figsize=(9, 5))
    data_to_plot = [desc_lens_by_class[cat] for cat in categories]
    plt.boxplot(data_to_plot, tick_labels=categories, patch_artist=True,
                boxprops=dict(facecolor='#8da0cb', color='#2b5c8f'),
                medianprops=dict(color='red', linewidth=1.5))
    
    plt.title('CYBERSEV-AI: Vulnerability Advisory Description Word Count by Severity')
    plt.xlabel('Base Severity Class')
    plt.ylabel('Word Count')
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(FIGURES_DIR, '02_description_length_boxplot.png'), dpi=300)
    plt.close()

    print(f"[+] Saved EDA figures to {FIGURES_DIR}")

def main():
    print("======================================================================")
    print("CYBERSEV-AI — PHASE 4 FEATURE ENGINEERING BUILD PIPELINE")
    print("======================================================================")
    
    # 1. Build & Serialize Feature Artifacts
    manifest = build_feature_artifacts()
    
    # 2. Load cleaned dataset for plotting
    records, _ = load_and_clean_nvd_dataset()
    generate_eda_figures(records)
    
    print("\n======================================================================")
    print("PHASE 4 FEATURE ENGINEERING COMPLETED SUCCESSFULLY")
    print("======================================================================")

if __name__ == '__main__':
    main()
