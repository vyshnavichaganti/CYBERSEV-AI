import hashlib
import os
import sys
import json
import joblib
import numpy as np
from scipy import sparse
from typing import Dict, Any, Optional

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.asset_context.asset_model import AssetContext
from src.preprocessing.text_cleaner import normalize_minimal
from src.explainability.linear_explainer import LinearFeatureExplainer, CLASSES
from src.risk_engine.kev_lookup import KEVLookup
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.ssvc import determine_ssvc_priority

MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "models"))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class CyberSevInferencePipeline:
    """
    Complete End-to-End Inference Pipeline for CYBERSEV-AI.
    Loads frozen ML model and pre-fitted preprocessing bundle with SHA-256 checksum
    and feature-dimension validation (no raw dataset reparsing or refitting at startup).
    """

    def __init__(self, models_dir: Optional[str] = None):
        self.models_dir = models_dir or MODELS_DIR
        manifest_path = os.path.join(self.models_dir, "artifacts_manifest.json")
        model_path = os.path.join(self.models_dir, "exp3_lr_combined_balanced.joblib")
        preproc_path = os.path.join(self.models_dir, "preprocessing_pipeline.joblib")

        if not os.path.exists(manifest_path):
            raise FileNotFoundError(
                f"Artifact integrity manifest missing at {manifest_path}. "
                "Run 'python scripts/serialize_preprocessing.py' to generate verified artifacts."
            )
        if not os.path.exists(model_path):
            raise FileNotFoundError(f"Model artifact not found at {model_path}")
        if not os.path.exists(preproc_path):
            raise FileNotFoundError(f"Preprocessing bundle not found at {preproc_path}")

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception as exc:
            raise RuntimeError(f"Corrupted artifact manifest at {manifest_path}: {exc}") from exc

        artifacts_meta = manifest.get("artifacts", {})
        expected_model_sha = artifacts_meta.get("model", {}).get("sha256")
        expected_preproc_sha = artifacts_meta.get("preprocessing", {}).get("sha256")
        expected_features = int(manifest.get("expected_feature_count", 0))

        actual_model_sha = _sha256_file(model_path)
        if not expected_model_sha or actual_model_sha != expected_model_sha:
            raise RuntimeError(
                f"Model artifact checksum mismatch for {model_path}: "
                f"expected {expected_model_sha}, got {actual_model_sha}"
            )

        actual_preproc_sha = _sha256_file(preproc_path)
        if not expected_preproc_sha or actual_preproc_sha != expected_preproc_sha:
            raise RuntimeError(
                f"Preprocessing artifact checksum mismatch for {preproc_path}: "
                f"expected {expected_preproc_sha}, got {actual_preproc_sha}"
            )

        try:
            self.model = joblib.load(model_path)
            bundle = joblib.load(preproc_path)
        except Exception as exc:
            raise RuntimeError(f"Failed to deserialize ML artifacts: {exc}") from exc

        if not isinstance(bundle, dict) or not all(
            k in bundle for k in ("word_vec", "cpe_enc", "feature_names")
        ):
            raise RuntimeError("Corrupted preprocessing bundle: missing required components.")

        self.word_vec = bundle["word_vec"]
        self.cpe_enc = bundle["cpe_enc"]
        self.feature_names = list(bundle["feature_names"])
        self.artifact_manifest = manifest
        self.model_version = manifest.get("model_version", "1.0.0-LR-Balanced")

        model_n_features = int(getattr(self.model, "n_features_in_", len(self.feature_names)))
        if len(self.feature_names) != model_n_features or (
            expected_features and len(self.feature_names) != expected_features
        ):
            raise RuntimeError(
                f"Feature dimension mismatch: preprocessing has {len(self.feature_names)} features, "
                f"model expects {model_n_features}, manifest expects {expected_features}."
            )

        self.explainer = LinearFeatureExplainer(self.model, self.feature_names)
        self.kev_lookup = KEVLookup()

    def predict_advisory(
        self,
        desc_text: str,
        cpe_vendor: str = "unknown_vendor",
        cpe_product: str = "unknown_product",
        cve_id: str = "CVE-2024-UNKNOWN",
        epss_score: Optional[float] = None,
        asset_criticality: float = 0.50,
        asset_context: Optional[AssetContext] = None,
    ) -> Dict[str, Any]:
        """Runs complete inference pipeline on raw advisory metadata."""
        desc_clean = normalize_minimal(desc_text)

        x_word = self.word_vec.transform([desc_clean])
        x_cpe = self.cpe_enc.transform([[cpe_vendor.lower(), cpe_product.lower()]])
        x_combined = sparse.hstack([x_word, x_cpe], format="csr")

        probs = self.model.predict_proba(x_combined)[0]
        pred_idx = int(np.argmax(probs))
        pred_severity = CLASSES[pred_idx]
        confidence = float(probs[pred_idx])

        explanation = self.explainer.explain_instance(x_combined, top_k=5)

        kev_info = self.kev_lookup.lookup(cve_id)
        is_kev = kev_info["is_kev"]

        effective_criticality = (
            float(asset_context.criticality)
            if asset_context is not None
            else float(asset_criticality)
        )

        risk_info = calculate_contextual_risk(
            pred_severity,
            epss_score,
            effective_criticality,
            is_kev=is_kev,
            asset_context=asset_context,
        )

        ssvc_info = determine_ssvc_priority(
            risk_info["risk_score"],
            pred_severity,
            epss_score,
            is_kev,
            effective_criticality,
        )

        return {
            "cve_id": cve_id,
            "input_metadata": {
                "cpe_vendor": cpe_vendor,
                "cpe_product": cpe_product,
                "asset_criticality": effective_criticality,
                "asset_impact_factor": risk_info["asset_component"],
            },
            "ml_severity_prediction": {
                "predicted_severity": pred_severity,
                "confidence": round(confidence, 4),
                "probabilities": {CLASSES[i]: round(float(probs[i]), 4) for i in range(4)},
            },
            "explainability": explanation,
            "exploitation_signals": {
                "epss_score": round(float(epss_score), 5) if epss_score is not None else None,
                "epss_available": epss_score is not None,
                "cisa_kev": kev_info,
            },
            "contextual_risk": risk_info,
            "ssvc_prioritization": ssvc_info,
        }


if __name__ == "__main__":
    import time
    t0 = time.time()
    pipeline = CyberSevInferencePipeline()
    startup_ms = (time.time() - t0) * 1000.0
    sample_res = pipeline.predict_advisory(
        desc_text="An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing crafted requests.",
        cpe_vendor="apache",
        cpe_product="http_server",
        cve_id="CVE-2023-25690",
        epss_score=0.75,
        asset_criticality=0.90,
    )
    print(f"[+] Startup time: {startup_ms:.1f} ms | Features: {len(pipeline.feature_names)}")
    print(json.dumps(sample_res, indent=2))
