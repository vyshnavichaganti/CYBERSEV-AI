import os
import sys
import json
import joblib
import numpy as np
from scipy import sparse
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.encoder import assert_zero_leakage
from src.models.metrics import evaluate_predictions

PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'processed'))
MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'models'))
os.makedirs(MODELS_DIR, exist_ok=True)

SEED = 42

def load_processed_data():
    """Loads processed feature matrices and target arrays."""
    y_train = np.load(os.path.join(PROCESSED_DIR, 'y_train.npy'))
    y_val = np.load(os.path.join(PROCESSED_DIR, 'y_val.npy'))
    y_test = np.load(os.path.join(PROCESSED_DIR, 'y_test.npy'))
    
    # Config A: Word TF-IDF
    X_train_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_train_word_tfidf.npz'))
    X_val_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_val_word_tfidf.npz'))
    X_test_word = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_test_word_tfidf.npz'))
    
    # Config B: Char TF-IDF
    X_train_char = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_train_char_tfidf.npz'))
    X_val_char = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_val_char_tfidf.npz'))
    X_test_char = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_test_char_tfidf.npz'))

    # Config C: Combined
    X_train_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_train_combined.npz'))
    X_val_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_val_combined.npz'))
    X_test_combined = sparse.load_npz(os.path.join(PROCESSED_DIR, 'X_test_combined.npz'))

    return {
        'y_train': y_train, 'y_val': y_val, 'y_test': y_test,
        'word': (X_train_word, X_val_word, X_test_word),
        'char': (X_train_char, X_val_char, X_test_char),
        'combined': (X_train_combined, X_val_combined, X_test_combined)
    }

def train_baselines():
    print("======================================================================")
    print("CYBERSEV-AI — EXPERIMENT PHASE 5A: BASELINE MODEL TRAINING")
    print("======================================================================")
    
    data = load_processed_data()
    y_train, y_val = data['y_train'], data['y_val']
    
    # Leakage Guard Check
    assert_zero_leakage(['word_tfidf_feature', 'cpe_vendor_oracle'])
    print("[+] Zero Target Leakage Assertion Passed!")
    
    results = {}
    
    # -------------------------------------------------------------------------
    # EXPERIMENT 0: Dummy Majority Classifier
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 0: Dummy Majority Classifier...")
    dummy = DummyClassifier(strategy='most_frequent')
    dummy.fit(data['word'][0], y_train)
    
    pred_val_dummy = dummy.predict(data['word'][1])
    metrics_dummy = evaluate_predictions(y_val, pred_val_dummy)
    print(f"    [Val] Macro F1: {metrics_dummy['macro_f1']} | Weighted F1: {metrics_dummy['weighted_f1']} | Ordinal MAE: {metrics_dummy['ordinal_mae']}")
    
    joblib.dump(dummy, os.path.join(MODELS_DIR, 'exp0_dummy_majority.joblib'))
    results['exp0_dummy_majority'] = {
        'model_name': 'Dummy Classifier (Majority Class)',
        'config': 'Majority Class',
        'val_metrics': metrics_dummy
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 1A: Word TF-IDF Logistic Regression (Unweighted)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 1A: Logistic Regression (Word TF-IDF, Unweighted)...")
    lr_unweighted = LogisticRegression(max_iter=1000, C=1.0, random_state=SEED)
    lr_unweighted.fit(data['word'][0], y_train)
    
    pred_val_lr_unweighted = lr_unweighted.predict(data['word'][1])
    metrics_lr_unweighted = evaluate_predictions(y_val, pred_val_lr_unweighted)
    print(f"    [Val] Macro F1: {metrics_lr_unweighted['macro_f1']} | LOW Recall: {metrics_lr_unweighted['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_lr_unweighted['ordinal_mae']}")
    
    joblib.dump(lr_unweighted, os.path.join(MODELS_DIR, 'exp1a_lr_word_unweighted.joblib'))
    results['exp1a_lr_word_unweighted'] = {
        'model_name': 'Logistic Regression (Word TF-IDF, Unweighted)',
        'config': 'Config A (Word TF-IDF)',
        'val_metrics': metrics_lr_unweighted
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 1B: Word TF-IDF Logistic Regression (Class-Weighted)
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 1B: Logistic Regression (Word TF-IDF, Balanced)...")
    lr_balanced = LogisticRegression(max_iter=1000, C=1.0, class_weight='balanced', random_state=SEED)
    lr_balanced.fit(data['word'][0], y_train)
    
    pred_val_lr_balanced = lr_balanced.predict(data['word'][1])
    metrics_lr_balanced = evaluate_predictions(y_val, pred_val_lr_balanced)
    print(f"    [Val] Macro F1: {metrics_lr_balanced['macro_f1']} | LOW Recall: {metrics_lr_balanced['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_lr_balanced['ordinal_mae']}")
    
    joblib.dump(lr_balanced, os.path.join(MODELS_DIR, 'exp1b_lr_word_balanced.joblib'))
    results['exp1b_lr_word_balanced'] = {
        'model_name': 'Logistic Regression (Word TF-IDF, Class-Weighted)',
        'config': 'Config A (Word TF-IDF)',
        'val_metrics': metrics_lr_balanced
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 2: Character TF-IDF Logistic Regression
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 2: Logistic Regression (Char TF-IDF, Balanced)...")
    lr_char = LogisticRegression(max_iter=1000, C=1.0, class_weight='balanced', random_state=SEED)
    lr_char.fit(data['char'][0], y_train)
    
    pred_val_lr_char = lr_char.predict(data['char'][1])
    metrics_lr_char = evaluate_predictions(y_val, pred_val_lr_char)
    print(f"    [Val] Macro F1: {metrics_lr_char['macro_f1']} | LOW Recall: {metrics_lr_char['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_lr_char['ordinal_mae']}")
    
    joblib.dump(lr_char, os.path.join(MODELS_DIR, 'exp2_lr_char_balanced.joblib'))
    results['exp2_lr_char_balanced'] = {
        'model_name': 'Logistic Regression (Char TF-IDF, Class-Weighted)',
        'config': 'Config B (Char TF-IDF)',
        'val_metrics': metrics_lr_char
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 3: Text + Structured CPE Logistic Regression
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 3: Logistic Regression (Word TF-IDF + CPE, Balanced)...")
    lr_combined = LogisticRegression(max_iter=1000, C=1.5, class_weight='balanced', random_state=SEED)
    lr_combined.fit(data['combined'][0], y_train)
    
    pred_val_lr_combined = lr_combined.predict(data['combined'][1])
    metrics_lr_combined = evaluate_predictions(y_val, pred_val_lr_combined)
    print(f"    [Val] Macro F1: {metrics_lr_combined['macro_f1']} | LOW Recall: {metrics_lr_combined['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_lr_combined['ordinal_mae']}")
    
    joblib.dump(lr_combined, os.path.join(MODELS_DIR, 'exp3_lr_combined_balanced.joblib'))
    results['exp3_lr_combined_balanced'] = {
        'model_name': 'Logistic Regression (Text + CPE, Class-Weighted)',
        'config': 'Config C (Word TF-IDF + CPE)',
        'val_metrics': metrics_lr_combined
    }

    # -------------------------------------------------------------------------
    # EXPERIMENT 4: Random Forest Classifier
    # -------------------------------------------------------------------------
    print("\n[*] Training Experiment 4: Random Forest Classifier (Config C, Balanced Subsample)...")
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=25,
        class_weight='balanced_subsample',
        random_state=SEED,
        n_jobs=-1
    )
    rf.fit(data['combined'][0], y_train)
    
    pred_val_rf = rf.predict(data['combined'][1])
    metrics_rf = evaluate_predictions(y_val, pred_val_rf)
    print(f"    [Val] Macro F1: {metrics_rf['macro_f1']} | LOW Recall: {metrics_rf['per_class']['LOW']['recall']} | Ordinal MAE: {metrics_rf['ordinal_mae']}")
    
    joblib.dump(rf, os.path.join(MODELS_DIR, 'exp4_rf_combined.joblib'))
    results['exp4_rf_combined'] = {
        'model_name': 'Random Forest Classifier (Config C)',
        'config': 'Config C (Word TF-IDF + CPE)',
        'val_metrics': metrics_rf
    }

    # Save baseline metrics
    with open(os.path.join(MODELS_DIR, 'baseline_results.json'), 'w') as f:
        json.dump(results, f, indent=2)
        
    print("\n[+] Baseline models successfully trained and evaluated on Validation set!")
    return results

if __name__ == '__main__':
    train_baselines()
