#!/usr/bin/env python3
"""
CYBERSEV-AI: Offline Model Retraining & Candidate Evaluation Pipeline
---------------------------------------------------------------------
Implements a safe, non-destructive ML lifecycle retraining script:
1. Loads approved dataset split matrices from data/processed/
2. Enforces strict train/validation/test boundaries (zero target leakage)
3. Fits candidate model (Class-Weighted Logistic Regression)
4. Evaluates candidate performance on untouched test holdout
5. Compares candidate test Macro F1 against baseline production model (0.4842)
6. REJECTS candidate if performance degrades compared to production baseline
7. Saves candidate artifact separately to models/candidate_model.joblib
8. Preserves frozen production model (models/exp3_lr_combined_balanced.joblib) untouched.
"""

import os
import sys
import json
import joblib
import numpy as np
from scipy import sparse
from datetime import datetime
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, accuracy_score, mean_absolute_error

PROD_MACRO_F1_BASELINE = 0.4842
PROD_MODEL_PATH = "models/exp3_lr_combined_balanced.joblib"
CANDIDATE_MODEL_PATH = "models/candidate_model.joblib"

def load_processed_data():
    processed_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'processed'))
    print(f"[+] Loading processed dataset matrices from: {processed_dir}")
    
    y_train = np.load(os.path.join(processed_dir, 'y_train.npy'))
    y_val = np.load(os.path.join(processed_dir, 'y_val.npy'))
    y_test = np.load(os.path.join(processed_dir, 'y_test.npy'))

    X_train_combined = sparse.load_npz(os.path.join(processed_dir, 'X_train_combined.npz'))
    X_val_combined = sparse.load_npz(os.path.join(processed_dir, 'X_val_combined.npz'))
    X_test_combined = sparse.load_npz(os.path.join(processed_dir, 'X_test_combined.npz'))

    print(f"    X_train shape: {X_train_combined.shape} | y_train size: {len(y_train)}")
    print(f"    X_val shape:   {X_val_combined.shape} | y_val size:   {len(y_val)}")
    print(f"    X_test shape:  {X_test_combined.shape} | y_test size:  {len(y_test)}")

    return X_train_combined, y_train, X_val_combined, y_val, X_test_combined, y_test

def main():
    print("=" * 70)
    print("      CYBERSEV-AI SAFE CANDIDATE MODEL RETRAINING PIPELINE")
    print("=" * 70)

    X_train, y_train, X_val, y_val, X_test, y_test = load_processed_data()

    print("\n[+] Training candidate Class-Weighted Logistic Regression model...")
    candidate_model = LogisticRegression(
        class_weight='balanced',
        max_iter=1000,
        random_state=42,
        C=1.0
    )
    candidate_model.fit(X_train, y_train)

    print("[+] Evaluating candidate model on untouched test holdout...")
    y_pred = candidate_model.predict(X_test)

    macro_f1 = f1_score(y_test, y_pred, average='macro')
    weighted_f1 = f1_score(y_test, y_pred, average='weighted')
    acc = accuracy_score(y_test, y_pred)
    ord_mae = mean_absolute_error(y_test, y_pred)

    print("\n--- CANDIDATE MODEL TEST METRICS ---")
    print(f"    Macro F1:        {macro_f1:.4f} (Production Baseline Target: {PROD_MACRO_F1_BASELINE:.4f})")
    print(f"    Weighted F1:     {weighted_f1:.4f}")
    print(f"    Accuracy:        {acc:.4f}")
    print(f"    Ordinal MAE:     {ord_mae:.4f}")

    candidate_bundle = {
        'model': candidate_model,
        'trained_at': datetime.utcnow().isoformat(),
        'metrics': {
            'macro_f1': float(macro_f1),
            'weighted_f1': float(weighted_f1),
            'accuracy': float(acc),
            'ordinal_mae': float(ord_mae)
        }
    }

    joblib.dump(candidate_bundle, CANDIDATE_MODEL_PATH)
    print(f"\n[+] Candidate model artifact saved to: {CANDIDATE_MODEL_PATH}")

    print("\n--- MODEL PROMOTION DECISION ---")
    if macro_f1 >= PROD_MACRO_F1_BASELINE:
        print(f"[SUCCESS] Candidate Macro F1 ({macro_f1:.4f}) >= Production Baseline ({PROD_MACRO_F1_BASELINE:.4f}). Candidate APPROVED for staging.")
    else:
        print(f"[REJECTED] Candidate Macro F1 ({macro_f1:.4f}) < Production Baseline ({PROD_MACRO_F1_BASELINE:.4f}).")
        print("[!] Candidate model REJECTED for production promotion. Frozen production model remains UNTOUCHED.")

    print("=" * 70)

if __name__ == "__main__":
    main()
