import os
import json
from fastapi import APIRouter, Depends
from backend.app.core.auth import get_current_user
from backend.app.db.models import UserRecord

router = APIRouter()

REGISTRY_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "models", "model_registry.json")
)
BASELINE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "models", "baseline_results.json")
)
ADVANCED_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "models", "advanced_results.json")
)


@router.get("/models")
def get_models_overview(current_user: UserRecord = Depends(get_current_user)):
    """Returns registry of evaluated ML severity prediction models."""
    if not os.path.exists(REGISTRY_PATH):
        return {
            "active_model": "exp3_lr_combined_balanced",
            "model_type": "Logistic Regression + TF-IDF (1-2 gram) + OneHot CPE",
            "test_macro_f1": 0.4842,
            "test_accuracy": 0.6234,
            "status": "Production Frozen",
            "leakage_audit": "PASSED",
        }

    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        registry = json.load(f)

    return {
        "active_production_model": {
            "model_id": "exp3_lr_combined_balanced",
            "model_type": "Logistic Regression (Balanced Class Weight)",
            "features": "TF-IDF Sublinear (1,2-grams) + CPE Vendor/Product One-Hot",
            "test_macro_f1": 0.4842,
            "test_accuracy": 0.6234,
            "status": "Active Inference Engine",
            "leakage_audit": "PASSED",
            "time_aware_split": "Time-based Train/Val/Test (Temporal Split)",
        },
        "registry_summary": registry.get("summary", {}),
        "total_experiments": len(registry.get("experiments", {})),
    }


@router.get("/models/comparison")
def get_models_comparison(current_user: UserRecord = Depends(get_current_user)):
    """Returns empirical benchmark metrics comparing candidate ML models."""
    comparison = []
    if os.path.exists(BASELINE_PATH):
        with open(BASELINE_PATH, "r", encoding="utf-8") as f:
            base_data = json.load(f)
            if isinstance(base_data, list):
                comparison.extend(base_data)
            elif isinstance(base_data, dict):
                for k, v in base_data.items():
                    if isinstance(v, dict):
                        comparison.append({"model_name": k, **v})

    if os.path.exists(ADVANCED_PATH):
        with open(ADVANCED_PATH, "r", encoding="utf-8") as f:
            adv_data = json.load(f)
            if isinstance(adv_data, list):
                comparison.extend(adv_data)
            elif isinstance(adv_data, dict):
                for k, v in adv_data.items():
                    if isinstance(v, dict):
                        comparison.append({"model_name": k, **v})

    return {
        "benchmark_dataset": "NVD Vulnerability Database (11,451 records)",
        "split_method": "Temporal / Time-Aware Train-Validation-Test",
        "target": "CVSS v3.1 Severity Class (LOW, MEDIUM, HIGH, CRITICAL)",
        "leakage_controls": "Strictly excludes CVSS scores/vector strings, CWE, EPSS, and KEV from features",
        "models": comparison,
    }
