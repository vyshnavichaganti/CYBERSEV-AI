import os
import sys
import json
import joblib
import numpy as np
from scipy import sparse
from sklearn.utils.class_weight import compute_sample_weight
import xgboost as xgb
import lightgbm as lgb
from sklearn.linear_model import Ridge

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.encoder import assert_zero_leakage
from src.models.metrics import evaluate_predictions

PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'processed'))
MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'models'))
os.makedirs(MODELS_DIR, exist_ok=True)

SEED = 42

def load_processed_data():
    y_train = np.load(os.path.join(PROCESSED_DIR, 'y_train.npy'))
    y_val = np.load(os.path.join(PROCESSED_DIR, 'y_val.npy'))
    y_test = np.load(os.path.join(PROCESSED_DIR, 'y_test.npy'))
    
    X_train_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_train_word_tfidf.npz'))
    X_val_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_val_word_tfidf.npz'))
    X_test_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_test_word_tfidf.npz'))

    X_train_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_train_combined.npz'))
    X_val_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_val_combined.npz'))
    X_test_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_test_combined.npz'))

    return {
        'y_train': y_train, 'y_val': y_val, 'y_test': y_test,
        'word': (X_train_word, X_val_word, X_test_word),
        'combined': (X_train_combined, X_val_combined, X_test_combined)
    }

def train_advanced_models():
    print("======================================================================", flush=True)
    print("CYBERSEV-AI — EXPERIMENT PHASE 5B: ADVANCED ML & ORDINAL MODELING", flush=True)
    print("======================================================================", flush=True)
    
    data = load_processed_data()
    y_train, y_val = data['y_train'], data['y_val']
    
    # Leakage Guard Check
    assert_zero_leakage(['word_tfidf_feature', 'cpe_vendor_oracle'])
    print("[+] Zero Target Leakage Assertion Passed!", flush=True)
    
    # Compute balanced sample weights for gradient boosting models
    sample_weights_train = compute_sample_weight('balanced', y_train)
    
    results = {}
    
    # -------------------------------------------------------------------------
    # EXPERIMENT 5A: XGBoost Classifier (Word TF-IDF)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 5A: XGBoost Classifier (Config A - Word TF-IDF)...", flush=True)
    xgb_word = xgb.XGBClassifier(
        n_estimators=100,
        learning_rate=0.08,
        max_depth=5,
        subsample=0.8,
        colsample_bytree=0.8,
        objective='multi:softprob',
        num_class=4,
        random_state=SEED,
        n_jobs=-1
    )
    xgb_word.fit(data['word'][0], y_train, sample_weight=sample_weights_train)
    
    pred_val_xgb_word = xgb_word.predict(data['word'][1])
    metrics_xgb_word = evaluate_predictions(y_val, pred_val_xgb_word)
    print(f"    [Val] Macro F1: {metrics_xgb_word['macro_f1']} | LOW Recall: {metrics_xgb_word['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_xgb_word['ordinal_mae']}", flush=True)
    
    joblib.dump(xgb_word, os.path.join(MODELS_DIR, 'exp5a_xgb_word.joblib'))
    results['exp5a_xgb_word'] = {
        'model_name': 'XGBoost Classifier (Word TF-IDF)',
        'config': 'Config A (Word TF-IDF)',
        'val_metrics': metrics_xgb_word
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 5B: XGBoost Classifier (Combined Text + CPE)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 5B: XGBoost Classifier (Config C - Text + CPE)...", flush=True)
    xgb_combined = xgb.XGBClassifier(
        n_estimators=120,
        learning_rate=0.08,
        max_depth=5,
        subsample=0.85,
        colsample_bytree=0.85,
        objective='multi:softprob',
        num_class=4,
        random_state=SEED,
        n_jobs=-1
    )
    xgb_combined.fit(data['combined'][0], y_train, sample_weight=sample_weights_train)
    
    pred_val_xgb_combined = xgb_combined.predict(data['combined'][1])
    metrics_xgb_combined = evaluate_predictions(y_val, pred_val_xgb_combined)
    print(f"    [Val] Macro F1: {metrics_xgb_combined['macro_f1']} | LOW Recall: {metrics_xgb_combined['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_xgb_combined['ordinal_mae']}", flush=True)
    
    joblib.dump(xgb_combined, os.path.join(MODELS_DIR, 'exp5b_xgb_combined.joblib'))
    results['exp5b_xgb_combined'] = {
        'model_name': 'XGBoost Classifier (Text + CPE)',
        'config': 'Config C (Word TF-IDF + CPE)',
        'val_metrics': metrics_xgb_combined
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 6: LightGBM Classifier (Combined Text + CPE)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 6: LightGBM Classifier (Config C - Text + CPE)...", flush=True)
    lgb_combined = lgb.LGBMClassifier(
        n_estimators=120,
        learning_rate=0.08,
        num_leaves=31,
        class_weight='balanced',
        random_state=SEED,
        n_jobs=-1,
        verbose=-1
    )
    lgb_combined.fit(data['combined'][0].astype(np.float32), y_train)
    
    pred_val_lgb_combined = lgb_combined.predict(data['combined'][1].astype(np.float32))
    metrics_lgb_combined = evaluate_predictions(y_val, pred_val_lgb_combined)
    print(f"    [Val] Macro F1: {metrics_lgb_combined['macro_f1']} | LOW Recall: {metrics_lgb_combined['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_lgb_combined['ordinal_mae']}", flush=True)
    
    joblib.dump(lgb_combined, os.path.join(MODELS_DIR, 'exp6_lgb_combined.joblib'))
    results['exp6_lgb_combined'] = {
        'model_name': 'LightGBM Classifier (Text + CPE)',
        'config': 'Config C (Word TF-IDF + CPE)',
        'val_metrics': metrics_lgb_combined
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 7: Ordinal Thresholding Regressor (Config C)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 7: Ordinal Thresholding Regressor (Config C)...", flush=True)
    ordinal_reg = Ridge(alpha=2.0, random_state=SEED)
    
    y_train_cont = y_train.astype(np.float64)
    ordinal_reg.fit(data['combined'][0], y_train_cont, sample_weight=sample_weights_train)
    
    pred_val_cont = ordinal_reg.predict(data['combined'][1])
    pred_val_ordinal = np.digitize(pred_val_cont, bins=[0.5, 1.5, 2.5])
    metrics_ordinal = evaluate_predictions(y_val, pred_val_ordinal)
    print(f"    [Val] Macro F1: {metrics_ordinal['macro_f1']} | LOW Recall: {metrics_ordinal['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_ordinal['ordinal_mae']}", flush=True)
    
    joblib.dump(ordinal_reg, os.path.join(MODELS_DIR, 'exp7_ordinal_regressor.joblib'))
    results['exp7_ordinal_regressor'] = {
        'model_name': 'Ordinal Thresholding Regressor',
        'config': 'Config C (Word TF-IDF + CPE)',
        'val_metrics': metrics_ordinal
    }

    # Save advanced metrics
    with open(os.path.join(MODELS_DIR, 'advanced_results.json'), 'w') as f:
        json.dump(results, f, indent=2)
        
    print("\n[+] Advanced ML and Ordinal models successfully trained and evaluated!", flush=True)
    return results

if __name__ == '__main__':
    train_advanced_models()
