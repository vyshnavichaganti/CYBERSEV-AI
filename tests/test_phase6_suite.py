import os
import sys
import unittest
import numpy as np
from scipy import sparse

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.encoder import assert_zero_leakage, TARGET_MAP
from src.explainability.linear_explainer import LinearFeatureExplainer, CLASSES
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.kev_lookup import KEVLookup
from src.risk_engine.ssvc import determine_ssvc_priority
from scripts.run_offline_inference import CyberSevInferencePipeline

class TestPhase6AutomatedSuite(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pipeline = CyberSevInferencePipeline()

    # 1. Frozen Model Tests
    def test_01_frozen_model_exists_and_loaded(self):
        """Test 1: Assert frozen model artifact loads cleanly."""
        self.assertIsNotNone(self.pipeline.model)
        self.assertEqual(len(self.pipeline.model.classes_), 4)

    def test_02_feature_dimension_compatibility(self):
        """Test 2: Assert feature dimensions match 10,267 features."""
        self.assertEqual(len(self.pipeline.feature_names), 10267)

    # 2. Leakage Guard Tests
    def test_03_zero_cvss_metric_rejection(self):
        """Test 3: Assert zero CVSS metric features exist in allowed feature set."""
        forbidden_cols = ['cvss_base_score', 'attack_vector', 'exploitability_subscore']
        for col in forbidden_cols:
            self.assertNotIn(col, self.pipeline.feature_names)

    def test_04_epss_isolation_assertion(self):
        """Test 4: Assert EPSS score is strictly excluded from ML feature names."""
        for fname in self.pipeline.feature_names:
            self.assertNotEqual(fname.lower(), 'epss')
            self.assertNotEqual(fname.lower(), 'epss_score')

    def test_05_kev_isolation_assertion(self):
        """Test 5: Assert CISA KEV flag is strictly excluded from ML feature names."""
        for fname in self.pipeline.feature_names:
            self.assertNotEqual(fname.lower(), 'cisa_kev')

    # 3. Probability & Output Bounds Tests
    def test_06_probability_sum_to_one(self):
        """Test 6: Assert predicted probabilities sum to 1.0."""
        res = self.pipeline.predict_advisory("SQL injection vulnerability in login parameter.")
        probs = list(res['ml_severity_prediction']['probabilities'].values())
        self.assertAlmostEqual(sum(probs), 1.0, places=3)

    def test_07_confidence_range_bounds(self):
        """Test 7: Assert confidence falls strictly in range [0.25, 1.0]."""
        res = self.pipeline.predict_advisory("Buffer overflow in router firmware.")
        conf = res['ml_severity_prediction']['confidence']
        self.assertTrue(0.25 <= conf <= 1.0)

    # 4. Explainability Tests
    def test_08_explainability_supporting_signals(self):
        """Test 8: Assert local explanation returns valid supporting signals."""
        res = self.pipeline.predict_advisory("Unauthenticated remote code execution vulnerability.")
        exp = res['explainability']
        self.assertIn('supporting_signals', exp)
        self.assertGreater(len(exp['supporting_signals']), 0)

    def test_09_explainability_counter_signals(self):
        """Test 9: Assert local explanation handles counter signals structure."""
        res = self.pipeline.predict_advisory("Local authenticated information disclosure.")
        exp = res['explainability']
        self.assertIn('counter_signals', exp)

    # 5. Contextual Risk Engine Tests
    def test_10_risk_score_calculation(self):
        """Test 10: Assert Risk Score formula 0.40*S + 0.35*EPSS + 0.25*A."""
        risk = calculate_contextual_risk('CRITICAL', epss_score=1.0, asset_criticality=1.0)
        self.assertEqual(risk['risk_score'], 1.0)
        self.assertEqual(risk['risk_band'], 'CRITICAL')

    def test_11_risk_score_low_band(self):
        """Test 11: Assert LOW risk band assignment for minimal inputs."""
        risk = calculate_contextual_risk('LOW', epss_score=0.0, asset_criticality=0.0)
        self.assertEqual(risk['risk_score'], 0.10)
        self.assertEqual(risk['risk_band'], 'LOW')

    def test_12_risk_score_bounds(self):
        """Test 12: Assert risk score is bounded strictly between 0.0 and 1.0."""
        risk = calculate_contextual_risk('HIGH', epss_score=0.45, asset_criticality=0.60)
        self.assertTrue(0.0 <= risk['risk_score'] <= 1.0)

    def test_13_invalid_severity_label_rejection(self):
        """Test 13: Assert Risk Engine rejects invalid severity label."""
        with self.assertRaises(ValueError):
            calculate_contextual_risk('INVALID_LABEL')

    # 6. KEV Lookup Tests
    def test_14_kev_lookup_non_kev(self):
        """Test 14: Assert KEV lookup handles non-KEV CVE."""
        kev = self.pipeline.kev_lookup.lookup('CVE-1999-0000')
        self.assertFalse(kev['is_kev'])

    def test_15_kev_lookup_invalid_id(self):
        """Test 15: Assert KEV lookup handles empty or malformed CVE ID."""
        kev = self.pipeline.kev_lookup.lookup('')
        self.assertFalse(kev['is_kev'])

    # 7. SSVC Prioritization Tests
    def test_16_ssvc_act_priority(self):
        """Test 16: Assert SSVC maps active exploitation on critical asset to ACT."""
        ssvc = determine_ssvc_priority(risk_score=0.85, predicted_severity='CRITICAL', epss_score=0.80, is_kev=True, asset_criticality=0.90)
        self.assertEqual(ssvc['priority'], 'ACT')

    def test_17_ssvc_track_priority(self):
        """Test 17: Assert SSVC maps low risk on standard asset to TRACK."""
        ssvc = determine_ssvc_priority(risk_score=0.15, predicted_severity='LOW', epss_score=0.01, is_kev=False, asset_criticality=0.20)
        self.assertEqual(ssvc['priority'], 'TRACK')

    def test_18_ssvc_attend_priority(self):
        """Test 18: Assert SSVC maps high severity without active exploitation to ATTEND."""
        ssvc = determine_ssvc_priority(risk_score=0.55, predicted_severity='HIGH', epss_score=0.02, is_kev=False, asset_criticality=0.50)
        self.assertEqual(ssvc['priority'], 'ATTEND')

    # 8. End-to-End Inference Tests
    def test_19_end_to_end_inference_output_schema(self):
        """Test 19: Assert end-to-end inference returns complete required schema."""
        res = self.pipeline.predict_advisory("Remote privilege escalation vulnerability in kernel.")
        required_keys = ['cve_id', 'input_metadata', 'ml_severity_prediction', 'explainability', 'exploitation_signals', 'contextual_risk', 'ssvc_prioritization']
        for k in required_keys:
            self.assertIn(k, res)

    def test_20_end_to_end_inference_reproducibility(self):
        """Test 20: Assert repeated inference calls produce deterministic predictions."""
        res1 = self.pipeline.predict_advisory("Cross-site scripting in search parameter.", cpe_vendor="wordpress", cpe_product="wordpress")
        res2 = self.pipeline.predict_advisory("Cross-site scripting in search parameter.", cpe_vendor="wordpress", cpe_product="wordpress")
        self.assertEqual(res1['ml_severity_prediction']['predicted_severity'], res2['ml_severity_prediction']['predicted_severity'])
        self.assertEqual(res1['contextual_risk']['risk_score'], res2['contextual_risk']['risk_score'])

if __name__ == '__main__':
    unittest.main()
