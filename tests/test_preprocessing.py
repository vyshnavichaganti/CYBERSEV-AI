import os
import sys
import re
import unittest
import numpy as np
from scipy import sparse

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.preprocessing.encoder import TARGET_MAP, assert_zero_leakage
from src.preprocessing.pipeline import load_and_clean_nvd_dataset, PROCESSED_DATA_DIR

class TestPreprocessingSanity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.records, cls.stats = load_and_clean_nvd_dataset()
        cls.train_recs = [r for r in cls.records if r['split'] == 'TRAIN']
        cls.val_recs = [r for r in cls.records if r['split'] == 'VAL']
        cls.test_recs = [r for r in cls.records if r['split'] == 'TEST']

    def test_01_no_cvss_metrics_in_feature_columns(self):
        """Sanity Test 1: Assert zero CVSS metrics present in inputs."""
        forbidden_terms = ['attack_vector', 'base_score', 'vectorstring', 'cvss_score']
        for r in self.records:
            for term in forbidden_terms:
                self.assertNotIn(term, r['desc_clean'])

    def test_02_no_epss_in_features(self):
        """Sanity Test 2: Assert EPSS is not present in raw feature inputs."""
        for r in self.records:
            self.assertNotIn('epss', r)

    def test_03_no_kev_in_features(self):
        """Sanity Test 3: Assert KEV flag is not present in raw feature inputs."""
        for r in self.records:
            self.assertNotIn('cisa_kev', r)

    def test_04_no_reference_urls_in_features(self):
        """Sanity Test 4: Assert reference URLs are excluded from feature inputs."""
        url_regex = re.compile(r'https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
        for r in self.records:
            self.assertNotIn('reference_urls', r)
            matches = url_regex.findall(r['desc_clean'])
            self.assertEqual(len(matches), 0, f"Raw URL domain found in description text: {matches}")

    def test_05_no_modified_timestamp(self):
        """Sanity Test 5: Assert modified timestamp is excluded."""
        for r in self.records:
            self.assertNotIn('lastModified', r)

    def test_06_target_leakage_assertion(self):
        """Sanity Test 6: Test target leakage assertion function."""
        safe_headers = ['word_tfidf_0', 'cpe_vendor_oracle', 'cpe_product_windows']
        self.assertTrue(assert_zero_leakage(safe_headers))
        
        with self.assertRaises(ValueError):
            assert_zero_leakage(['base_score'])

    def test_07_correct_ordinal_target_encoding(self):
        """Sanity Test 9: Assert target mapping LOW=0, MED=1, HIGH=2, CRITICAL=3."""
        self.assertEqual(TARGET_MAP['LOW'], 0)
        self.assertEqual(TARGET_MAP['MEDIUM'], 1)
        self.assertEqual(TARGET_MAP['HIGH'], 2)
        self.assertEqual(TARGET_MAP['CRITICAL'], 3)

    def test_08_no_cross_split_duplicate_descriptions(self):
        """Sanity Test 10: Assert zero identical descriptions cross split boundaries."""
        train_texts = set(r['desc_clean'] for r in self.train_recs)
        val_texts = set(r['desc_clean'] for r in self.val_recs)
        test_texts = set(r['desc_clean'] for r in self.test_recs)
        
        # Check Train vs Val
        overlap_train_val = train_texts.intersection(val_texts)
        self.assertEqual(len(overlap_train_val), 0, f"Cross-split duplicate text leakage found between Train and Val: {overlap_train_val}")
        
        # Check Train vs Test
        overlap_train_test = train_texts.intersection(test_texts)
        self.assertEqual(len(overlap_train_test), 0, f"Cross-split duplicate text leakage found between Train and Test: {overlap_train_test}")
        
        # Check Val vs Test
        overlap_val_test = val_texts.intersection(test_texts)
        self.assertEqual(len(overlap_val_test), 0, f"Cross-split duplicate text leakage found between Val and Test: {overlap_val_test}")

    def test_09_record_count_consistency(self):
        """Sanity Test 11: Assert record counts match total usable records."""
        total_parts = len(self.train_recs) + len(self.val_recs) + len(self.test_recs)
        self.assertEqual(len(self.records), total_parts)

if __name__ == '__main__':
    unittest.main()
