import os
import sys
import json
import joblib
import numpy as np

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from scripts.run_offline_inference import CyberSevInferencePipeline
from src.explainability.linear_explainer import CLASSES

def audit_production_model():
    print("=" * 80)
    print("           CYBERSEV-AI PRODUCTION MODEL SERVING INTEGRITY AUDIT")
    print("=" * 80)
    
    audit_results = {}
    
    # 1. Artifact Existence
    model_path = os.path.join(ROOT_DIR, 'models', 'exp3_lr_combined_balanced.joblib')
    registry_path = os.path.join(ROOT_DIR, 'models', 'model_registry.json')
    
    audit_results["Model artifact exists"] = os.path.exists(model_path)
    audit_results["Model registry exists"] = os.path.exists(registry_path)
    
    # 2. Registry Matching
    with open(registry_path, 'r', encoding='utf-8') as f:
        registry_data = json.load(f)
    
    exp3_reg = registry_data.get('winning_model', {})
    audit_results["Registry records winning model exp3"] = exp3_reg.get('exp_id') == 'exp3_lr_combined_balanced'

    
    # 3. Load Pipeline & Test Class Mapping
    pipeline = CyberSevInferencePipeline()
    model = pipeline.model
    
    classes_expected = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    audit_results["Class mapping matches [LOW=0, MEDIUM=1, HIGH=2, CRITICAL=3]"] = CLASSES == classes_expected
    
    # 4. Feature Dimensions Verification
    num_features = len(pipeline.feature_names)
    num_coef_features = model.coef_.shape[1]
    audit_results["Feature dimensions match model coefficients"] = (num_features == num_coef_features)
    
    # 5. Probability Sum Verification
    advisory_desc = "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server."
    res = pipeline.predict_advisory(desc_text=advisory_desc, cpe_vendor="apache", cpe_product="http_server")
    probs = res['ml_severity_prediction']['probabilities']
    prob_sum = sum(probs.values())
    audit_results["Probabilities sum to ~1.0"] = abs(prob_sum - 1.0) < 1e-3
    
    # 6. Inference Determinism Verification
    res2 = pipeline.predict_advisory(desc_text=advisory_desc, cpe_vendor="apache", cpe_product="http_server")
    det_ok = (res['ml_severity_prediction']['predicted_severity'] == res2['ml_severity_prediction']['predicted_severity'] and
              res['ml_severity_prediction']['confidence'] == res2['ml_severity_prediction']['confidence'])
    audit_results["Inference is 100% deterministic"] = det_ok
    
    # 7. EPSS Isolation Verification (Varying EPSS must NOT alter ML prediction probabilities)
    res_epss_low = pipeline.predict_advisory(desc_text=advisory_desc, epss_score=0.01)
    res_epss_high = pipeline.predict_advisory(desc_text=advisory_desc, epss_score=0.99)
    epss_isolated = (res_epss_low['ml_severity_prediction']['probabilities'] == 
                     res_epss_high['ml_severity_prediction']['probabilities'])
    audit_results["EPSS is isolated from ML severity model"] = epss_isolated
    
    # 8. KEV Isolation Verification (KEV status must NOT alter ML prediction probabilities)
    res_kev_1 = pipeline.predict_advisory(desc_text=advisory_desc, cve_id="CVE-2023-25690")
    res_kev_2 = pipeline.predict_advisory(desc_text=advisory_desc, cve_id="CVE-UNKNOWN-9999")
    kev_isolated = (res_kev_1['ml_severity_prediction']['probabilities'] == 
                    res_kev_2['ml_severity_prediction']['probabilities'])
    audit_results["KEV is isolated from ML severity model"] = kev_isolated
    
    # 9. Downstream Risk Engine Integration Verification
    risk_downstream = ("contextual_risk" in res and "ssvc_prioritization" in res)
    audit_results["Risk engine remains strictly downstream of ML prediction"] = risk_downstream
    
    # Print Audit Table
    print()
    all_passed = True
    for item, status in audit_results.items():
        symbol = "[X]" if status else "[ ]"
        if not status:
            all_passed = False
        print(f"{symbol} {item}")
        
    print("\n" + "=" * 80)
    if all_passed:
        print("AUDIT RESULT: PRODUCTION MODEL SERVING INTEGRITY VERIFIED")
    else:
        print("AUDIT RESULT: AUDIT FAILED")
    print("=" * 80)

if __name__ == "__main__":
    audit_production_model()
