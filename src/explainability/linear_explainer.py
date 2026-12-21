import numpy as np
from typing import Dict, Any, List, Tuple
from scipy import sparse

CLASSES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

class LinearFeatureExplainer:
    """
    Linear Model Feature Attribution Explainer for Class-Weighted Logistic Regression.
    Calculates exact linear contribution: Contrib(j, c) = beta_{j, c} * x_j.
    """
    def __init__(self, model: Any, feature_names: List[str]):
        self.model = model
        self.feature_names = np.array(feature_names)
        self.coef = model.coef_  # Shape: (num_classes, num_features)
        self.intercept = model.intercept_  # Shape: (num_classes,)
        self.num_classes = len(CLASSES)

    def explain_instance(self, x_vector: sparse.csr_matrix, top_k: int = 5) -> Dict[str, Any]:
        """
        Generates local explanation for a single vulnerability feature vector x_vector.
        """
        if sparse.issparse(x_vector):
            x_dense = x_vector.toarray().flatten()
        else:
            x_dense = np.array(x_vector).flatten()
            
        probs = self.model.predict_proba(x_vector.reshape(1, -1))[0]
        pred_class_idx = int(np.argmax(probs))
        pred_severity = CLASSES[pred_class_idx]
        
        # Calculate contributions for predicted class: contrib = coef[pred_class_idx] * x_dense
        class_coefs = self.coef[pred_class_idx]
        contributions = class_coefs * x_dense
        
        # Non-zero active features
        active_indices = np.where(x_dense > 0)[0]
        
        supporting_signals = []
        counter_signals = []
        
        if len(active_indices) > 0:
            active_contribs = [(idx, contributions[idx]) for idx in active_indices]
            active_contribs.sort(key=lambda item: item[1], reverse=True)
            
            # Positive contributions (supporting signals)
            for idx, val in active_contribs:
                if val > 0 and len(supporting_signals) < top_k:
                    fname = str(self.feature_names[idx])
                    supporting_signals.append({'feature': fname, 'weight': round(float(val), 4)})
                    
            # Negative contributions (counter-signals)
            for idx, val in reversed(active_contribs):
                if val < 0 and len(counter_signals) < top_k:
                    fname = str(self.feature_names[idx])
                    counter_signals.append({'feature': fname, 'weight': round(float(val), 4)})

        return {
            'predicted_severity': pred_severity,
            'probabilities': {CLASSES[i]: round(float(probs[i]), 4) for i in range(4)},
            'confidence': round(float(probs[pred_class_idx]), 4),
            'supporting_signals': supporting_signals,
            'counter_signals': counter_signals
        }

    def get_global_top_features(self, top_k: int = 15) -> Dict[str, List[Tuple[str, float]]]:
        """Returns top positive coefficient features for each severity class."""
        global_features = {}
        for c_idx, c_name in enumerate(CLASSES):
            coefs = self.coef[c_idx]
            top_indices = np.argsort(coefs)[-top_k:][::-1]
            global_features[c_name] = [(str(self.feature_names[idx]), round(float(coefs[idx]), 4)) for idx in top_indices]
        return global_features

    def get_adjacent_differential_features(self, top_k: int = 10) -> Dict[str, List[Tuple[str, float]]]:
        """Returns top features distinguishing adjacent severity classes (e.g. LOW vs MED)."""
        adj_features = {}
        transitions = [
            ('LOW_vs_MEDIUM', 0, 1),
            ('MEDIUM_vs_HIGH', 1, 2),
            ('HIGH_vs_CRITICAL', 2, 3)
        ]
        for name, c1, c2 in transitions:
            diff_coefs = self.coef[c2] - self.coef[c1]
            top_indices = np.argsort(diff_coefs)[-top_k:][::-1]
            adj_features[name] = [(str(self.feature_names[idx]), round(float(diff_coefs[idx]), 4)) for idx in top_indices]
        return adj_features
