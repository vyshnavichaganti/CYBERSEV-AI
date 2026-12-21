import numpy as np
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, f1_score,
    precision_score, recall_score, confusion_matrix, precision_recall_fscore_support
)
from typing import Dict, Any

CLASSES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

def calculate_ordinal_mae(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    """Calculates Mean Absolute Error between ordinal target integers (0..3)."""
    return float(np.mean(np.abs(y_true - y_pred)))

def evaluate_predictions(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
    """
    Computes a comprehensive suite of evaluation metrics:
    - Accuracy, Balanced Accuracy, Macro F1, Weighted F1
    - Per-class Precision, Recall, F1 for LOW, MEDIUM, HIGH, CRITICAL
    - Ordinal MAE
    - Raw Confusion Matrix
    """
    acc = float(accuracy_score(y_true, y_pred))
    bal_acc = float(balanced_accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, average='macro'))
    weighted_f1 = float(f1_score(y_true, y_pred, average='weighted'))
    ordinal_mae = calculate_ordinal_mae(y_true, y_pred)
    
    prec, rec, f1, supp = precision_recall_fscore_support(y_true, y_pred, labels=[0, 1, 2, 3], zero_division=0)
    
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1, 2, 3]).tolist()
    
    return {
        'accuracy': round(acc, 4),
        'balanced_accuracy': round(bal_acc, 4),
        'macro_f1': round(macro_f1, 4),
        'weighted_f1': round(weighted_f1, 4),
        'ordinal_mae': round(ordinal_mae, 4),
        'per_class': {
            'LOW': {'precision': round(float(prec[0]), 4), 'recall': round(float(rec[0]), 4), 'f1': round(float(f1[0]), 4), 'support': int(supp[0])},
            'MEDIUM': {'precision': round(float(prec[1]), 4), 'recall': round(float(rec[1]), 4), 'f1': round(float(f1[1]), 4), 'support': int(supp[1])},
            'HIGH': {'precision': round(float(prec[2]), 4), 'recall': round(float(rec[2]), 4), 'f1': round(float(f1[2]), 4), 'support': int(supp[2])},
            'CRITICAL': {'precision': round(float(prec[3]), 4), 'recall': round(float(rec[3]), 4), 'f1': round(float(f1[3]), 4), 'support': int(supp[3])}
        },
        'confusion_matrix': cm
    }
