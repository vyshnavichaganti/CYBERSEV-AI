import os
import sys
import json
import csv
import joblib
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from scipy import sparse
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder
from sklearn.metrics import classification_report, confusion_matrix, f1_score, accuracy_score, balanced_accuracy_score

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.models.metrics import evaluate_predictions, CLASSES
from src.preprocessing.encoder import TARGET_MAP, REVERSE_TARGET_MAP, assert_zero_leakage
from src.preprocessing.pipeline import load_and_clean_nvd_dataset

PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'processed'))
MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'models'))
REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'reports'))
FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'reports', 'figures'))

os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(FIGURES_DIR, exist_ok=True)

SEED = 42


def run_nlp_experiments():
    print("======================================================================")
    print("CYBERSEV-AI — PHASE 2: NLP SEVERITY PREDICTION IMPROVEMENT & EVALUATION")
    print("======================================================================")

    # 1. Load Cleaned Dataset with strict temporal splits
    records, stats = load_and_clean_nvd_dataset()
    print(f"[*] Dataset loaded: {len(records)} total usable records.")
    
    train_recs = [r for r in records if r['split'] == 'TRAIN']
    val_recs = [r for r in records if r['split'] == 'VAL']
    test_recs = [r for r in records if r['split'] == 'TEST']

    print(f"    TRAIN (2016-2021): {len(train_recs)} records")
    print(f"    VAL   (2022)     : {len(val_recs)} records")
    print(f"    TEST  (2023-2025): {len(test_recs)} records")

    train_texts = [r['desc_clean'] for r in train_recs]
    val_texts = [r['desc_clean'] for r in val_recs]
    test_texts = [r['desc_clean'] for r in test_recs]

    y_train = np.array([TARGET_MAP[r['severity']] for r in train_recs])
    y_val = np.array([TARGET_MAP[r['severity']] for r in val_recs])
    y_test = np.array([TARGET_MAP[r['severity']] for r in test_recs])

    # 2. Train and Validate Controlled Feature Extractors (Fitted ONLY on TRAIN)
    print("\n[*] Fitting Feature Extractors Strictly on TRAIN...")
    
    # Config 1: Word TF-IDF Unigram Only (1, 1)
    vec_unigram = TfidfVectorizer(
        ngram_range=(1, 1),
        min_df=3,
        max_df=0.90,
        sublinear_tf=True,
        max_features=10000
    )
    X_train_unigram = vec_unigram.fit_transform(train_texts)
    X_val_unigram = vec_unigram.transform(val_texts)
    X_test_unigram = vec_unigram.transform(test_texts)
    assert_zero_leakage(vec_unigram.get_feature_names_out())

    # Config 2: Word TF-IDF Unigram + Bigram (1, 2)
    vec_bigram = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=3,
        max_df=0.90,
        sublinear_tf=True,
        max_features=10000
    )
    X_train_bigram = vec_bigram.fit_transform(train_texts)
    X_val_bigram = vec_bigram.transform(val_texts)
    X_test_bigram = vec_bigram.transform(test_texts)
    assert_zero_leakage(vec_bigram.get_feature_names_out())

    # Config 3: Structured CPE features
    train_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in train_recs]
    val_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in val_recs]
    test_cpe = [[r['cpe_vendor'], r['cpe_product']] for r in test_recs]
    cpe_encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=True, min_frequency=5)
    X_train_cpe = cpe_encoder.fit_transform(train_cpe)
    X_val_cpe = cpe_encoder.transform(val_cpe)
    X_test_cpe = cpe_encoder.transform(test_cpe)

    # Combined Text + CPE
    X_train_comb_unigram = sparse.hstack([X_train_unigram, X_train_cpe], format='csr')
    X_val_comb_unigram = sparse.hstack([X_val_unigram, X_val_cpe], format='csr')
    X_test_comb_unigram = sparse.hstack([X_test_unigram, X_test_cpe], format='csr')

    X_train_comb_bigram = sparse.hstack([X_train_bigram, X_train_cpe], format='csr')
    X_val_comb_bigram = sparse.hstack([X_val_bigram, X_val_cpe], format='csr')
    X_test_comb_bigram = sparse.hstack([X_test_bigram, X_test_cpe], format='csr')

    print("[+] Feature matrices constructed with zero target leakage!")

    # 3. Model Grid Specifications
    # Hyperparameter tuning strictly on TRAIN + VAL
    candidate_configs = [
        # --- Baselines ---
        {
            "id": "lr_word_unigram_unweighted",
            "name": "Logistic Regression (Unigrams, Unweighted)",
            "feature_set": "TF-IDF (1, 1)",
            "model_type": "Logistic Regression",
            "X_train": X_train_unigram,
            "X_val": X_val_unigram,
            "X_test": X_test_unigram,
            "clf": LogisticRegression(C=1.0, max_iter=1000, random_state=SEED),
        },
        {
            "id": "lr_word_unigram_balanced",
            "name": "Logistic Regression (Unigrams, Balanced)",
            "feature_set": "TF-IDF (1, 1)",
            "model_type": "Logistic Regression",
            "X_train": X_train_unigram,
            "X_val": X_val_unigram,
            "X_test": X_test_unigram,
            "clf": LogisticRegression(C=1.0, class_weight='balanced', max_iter=1000, random_state=SEED),
        },
        {
            "id": "lr_word_bigram_balanced",
            "name": "Logistic Regression (Unigrams+Bigrams, Balanced)",
            "feature_set": "TF-IDF (1, 2)",
            "model_type": "Logistic Regression",
            "X_train": X_train_bigram,
            "X_val": X_val_bigram,
            "X_test": X_test_bigram,
            "clf": LogisticRegression(C=1.0, class_weight='balanced', max_iter=1000, random_state=SEED),
        },
        {
            "id": "lr_combined_bigram_balanced",
            "name": "Existing Winner: Logistic Regression (TF-IDF (1,2) + CPE, Balanced)",
            "feature_set": "TF-IDF (1, 2) + CPE",
            "model_type": "Logistic Regression",
            "X_train": X_train_comb_bigram,
            "X_val": X_val_comb_bigram,
            "X_test": X_test_comb_bigram,
            "clf": LogisticRegression(C=1.5, class_weight='balanced', max_iter=1000, random_state=SEED),
        },
        # --- Linear SVM Approaches ---
        {
            "id": "svm_word_unigram_balanced",
            "name": "Linear SVM (Unigrams, Balanced)",
            "feature_set": "TF-IDF (1, 1)",
            "model_type": "Linear SVM",
            "X_train": X_train_unigram,
            "X_val": X_val_unigram,
            "X_test": X_test_unigram,
            "clf": LinearSVC(C=0.5, class_weight='balanced', max_iter=2000, random_state=SEED),
        },
        {
            "id": "svm_word_bigram_balanced",
            "name": "Linear SVM (Unigrams+Bigrams, Balanced)",
            "feature_set": "TF-IDF (1, 2)",
            "model_type": "Linear SVM",
            "X_train": X_train_bigram,
            "X_val": X_val_bigram,
            "X_test": X_test_bigram,
            "clf": LinearSVC(C=0.5, class_weight='balanced', max_iter=2000, random_state=SEED),
        },
        {
            "id": "svm_combined_bigram_balanced",
            "name": "Linear SVM (TF-IDF (1,2) + CPE, Balanced)",
            "feature_set": "TF-IDF (1, 2) + CPE",
            "model_type": "Linear SVM",
            "X_train": X_train_comb_bigram,
            "X_val": X_val_comb_bigram,
            "X_test": X_test_comb_bigram,
            "clf": LinearSVC(C=0.5, class_weight='balanced', max_iter=2000, random_state=SEED),
        },
    ]

    # Hyperparameter tuning on Validation split for Linear SVM
    print("\n[*] Hyperparameter Tuning for Linear SVM on Validation Set (C sweep)...")
    best_svm_c = 0.5
    best_svm_val_f1 = 0.0
    for c_val in [0.05, 0.1, 0.25, 0.5, 1.0, 2.0]:
        tuning_svm = LinearSVC(C=c_val, class_weight='balanced', max_iter=2000, random_state=SEED)
        tuning_svm.fit(X_train_comb_bigram, y_train)
        pred_val = tuning_svm.predict(X_val_comb_bigram)
        f1_val = f1_score(y_val, pred_val, average='macro')
        print(f"    C = {c_val:<4} -> Val Macro-F1 = {f1_val:.4f}")
        if f1_val > best_svm_val_f1:
            best_svm_val_f1 = f1_val
            best_svm_c = c_val

    print(f"[+] Optimal Linear SVM C chosen on Validation set: C = {best_svm_c} (Val Macro-F1 = {best_svm_val_f1:.4f})")
    # Update candidate config with tuned C
    for cfg in candidate_configs:
        if cfg["model_type"] == "Linear SVM":
            cfg["clf"].set_params(C=best_svm_c)

    # 4. Train, Evaluate on Validation, and Evaluate on Test
    results_summary = []
    models_dict = {}

    print("\n[*] Training and Evaluating All Models...")
    for cfg in candidate_configs:
        model = cfg["clf"]
        model.fit(cfg["X_train"], y_train)
        models_dict[cfg["id"]] = model

        # Validation prediction
        pred_val = model.predict(cfg["X_val"])
        val_eval = evaluate_predictions(y_val, pred_val)

        # Test prediction (single evaluation)
        pred_test = model.predict(cfg["X_test"])
        test_eval = evaluate_predictions(y_test, pred_test)

        print(f"\n[-] Model: {cfg['name']}")
        print(f"    Validation -> Macro-F1: {val_eval['macro_f1']:.4f} | Acc: {val_eval['accuracy']:.4f} | Ordinal MAE: {val_eval['ordinal_mae']:.4f}")
        print(f"    Test       -> Macro-F1: {test_eval['macro_f1']:.4f} | Acc: {test_eval['accuracy']:.4f} | Bal Acc: {test_eval['balanced_accuracy']:.4f} | Ordinal MAE: {test_eval['ordinal_mae']:.4f}")
        print(f"    Test Per-Class F1 -> LOW: {test_eval['per_class']['LOW']['f1']:.4f} | MED: {test_eval['per_class']['MEDIUM']['f1']:.4f} | HIGH: {test_eval['per_class']['HIGH']['f1']:.4f} | CRIT: {test_eval['per_class']['CRITICAL']['f1']:.4f}")

        results_summary.append({
            "model_id": cfg["id"],
            "model_name": cfg["name"],
            "model_type": cfg["model_type"],
            "feature_set": cfg["feature_set"],
            "val_macro_f1": val_eval["macro_f1"],
            "val_accuracy": val_eval["accuracy"],
            "val_balanced_acc": val_eval["balanced_accuracy"],
            "val_ordinal_mae": val_eval["ordinal_mae"],
            "test_accuracy": test_eval["accuracy"],
            "test_macro_f1": test_eval["macro_f1"],
            "test_balanced_acc": test_eval["balanced_accuracy"],
            "test_weighted_f1": test_eval["weighted_f1"],
            "test_ordinal_mae": test_eval["ordinal_mae"],
            "test_low_precision": test_eval["per_class"]["LOW"]["precision"],
            "test_low_recall": test_eval["per_class"]["LOW"]["recall"],
            "test_low_f1": test_eval["per_class"]["LOW"]["f1"],
            "test_med_precision": test_eval["per_class"]["MEDIUM"]["precision"],
            "test_med_recall": test_eval["per_class"]["MEDIUM"]["recall"],
            "test_med_f1": test_eval["per_class"]["MEDIUM"]["f1"],
            "test_high_precision": test_eval["per_class"]["HIGH"]["precision"],
            "test_high_recall": test_eval["per_class"]["HIGH"]["recall"],
            "test_high_f1": test_eval["per_class"]["HIGH"]["f1"],
            "test_crit_precision": test_eval["per_class"]["CRITICAL"]["precision"],
            "test_crit_recall": test_eval["per_class"]["CRITICAL"]["recall"],
            "test_crit_f1": test_eval["per_class"]["CRITICAL"]["f1"],
            "val_eval": val_eval,
            "test_eval": test_eval,
            "test_cm": test_eval["confusion_matrix"],
        })

    # 5. Export Deliverable: severity_model_comparison.csv
    csv_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'severity_model_comparison.csv'))
    fieldnames = [
        "model_id", "model_name", "model_type", "feature_set",
        "val_macro_f1", "val_accuracy", "val_balanced_acc", "val_ordinal_mae",
        "test_accuracy", "test_macro_f1", "test_balanced_acc", "test_weighted_f1", "test_ordinal_mae",
        "test_low_precision", "test_low_recall", "test_low_f1",
        "test_med_precision", "test_med_recall", "test_med_f1",
        "test_high_precision", "test_high_recall", "test_high_f1",
        "test_crit_precision", "test_crit_recall", "test_crit_f1",
    ]
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results_summary:
            row = {k: r[k] for k in fieldnames}
            writer.writerow(row)
    print(f"\n[+] Successfully exported severity model comparison to: {csv_path}")

    # 6. Generate Figures: Confusion Matrix & Unigram vs Bigram Analysis
    fig_cm_path = os.path.join(FIGURES_DIR, '09_severity_models_confusion_matrices.png')
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    # Confusion matrix for Baseline LR
    baseline_r = [r for r in results_summary if r["model_id"] == "lr_combined_bigram_balanced"][0]
    cm_lr = np.array(baseline_r["test_cm"])
    cm_lr_norm = cm_lr.astype('float') / cm_lr.sum(axis=1)[:, np.newaxis]
    sns.heatmap(cm_lr_norm, annot=True, fmt='.2f', cmap='Blues', xticklabels=CLASSES, yticklabels=CLASSES, ax=axes[0])
    axes[0].set_title(f"Baseline: Logistic Regression (TF-IDF+CPE)\nTest Macro-F1: {baseline_r['test_macro_f1']:.4f} | Acc: {baseline_r['test_accuracy']:.4f}")
    axes[0].set_xlabel("Predicted Severity")
    axes[0].set_ylabel("True CVSS v3.1 Severity")

    # Confusion matrix for Linear SVM
    svm_r = [r for r in results_summary if r["model_id"] == "svm_combined_bigram_balanced"][0]
    cm_svm = np.array(svm_r["test_cm"])
    cm_svm_norm = cm_svm.astype('float') / cm_svm.sum(axis=1)[:, np.newaxis]
    sns.heatmap(cm_svm_norm, annot=True, fmt='.2f', cmap='Greens', xticklabels=CLASSES, yticklabels=CLASSES, ax=axes[1])
    axes[1].set_title(f"Evaluated: Linear SVM (TF-IDF+CPE)\nTest Macro-F1: {svm_r['test_macro_f1']:.4f} | Acc: {svm_r['test_accuracy']:.4f}")
    axes[1].set_xlabel("Predicted Severity")
    axes[1].set_ylabel("True CVSS v3.1 Severity")

    plt.tight_layout()
    plt.savefig(fig_cm_path, dpi=300)
    plt.close()
    print(f"[+] Saved comparative confusion matrix figure to: {fig_cm_path}")

    # Figure: Unigram vs Unigram+Bigram Comparison Bar Chart
    fig_ngram_path = os.path.join(FIGURES_DIR, '10_unigram_vs_bigram_comparison.png')
    plt.figure(figsize=(9, 5))
    ngram_comp = [
        ("LR Unigram", [r for r in results_summary if r["model_id"] == "lr_word_unigram_balanced"][0]["test_macro_f1"]),
        ("LR (1,2) N-Grams", [r for r in results_summary if r["model_id"] == "lr_word_bigram_balanced"][0]["test_macro_f1"]),
        ("SVM Unigram", [r for r in results_summary if r["model_id"] == "svm_word_unigram_balanced"][0]["test_macro_f1"]),
        ("SVM (1,2) N-Grams", [r for r in results_summary if r["model_id"] == "svm_word_bigram_balanced"][0]["test_macro_f1"]),
    ]
    labels, f1s = zip(*ngram_comp)
    bars = plt.bar(labels, f1s, color=['#4299e1', '#2b6cb0', '#48bb78', '#2f855a'])
    plt.title("Controlled Experiment: Unigram vs Unigram+Bigram TF-IDF (Test Macro-F1)")
    plt.ylabel("Test Macro-F1 Score")
    plt.ylim(0, 0.60)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    for bar in bars:
        h = bar.get_height()
        plt.text(bar.get_x() + bar.get_width() / 2, h + 0.01, f"{h:.4f}", ha='center', fontsize=10, fontweight='bold')
    plt.tight_layout()
    plt.savefig(fig_ngram_path, dpi=300)
    plt.close()
    print(f"[+] Saved n-gram comparison figure to: {fig_ngram_path}")

    return results_summary


if __name__ == '__main__':
    run_nlp_experiments()
