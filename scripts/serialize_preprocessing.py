import hashlib
import json
import os
import sys
import time
import joblib
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.preprocessing.pipeline import load_and_clean_nvd_dataset

MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "models"))
MODEL_FILE = "exp3_lr_combined_balanced.joblib"
PREPROC_FILE = "preprocessing_pipeline.joblib"
MANIFEST_FILE = "artifacts_manifest.json"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def serialize_preprocessing_artifacts() -> dict:
    model_path = os.path.join(MODELS_DIR, MODEL_FILE)
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Frozen model artifact missing: {model_path}")

    model = joblib.load(model_path)

    records, _ = load_and_clean_nvd_dataset()
    train_recs = [r for r in records if r["split"] == "TRAIN"]
    train_texts = [r["desc_clean"] for r in train_recs]
    train_cpe = [[r["cpe_vendor"], r["cpe_product"]] for r in train_recs]

    word_vec = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=3,
        max_df=0.90,
        sublinear_tf=True,
        max_features=10000,
    )
    word_vec.fit(train_texts)

    cpe_enc = OneHotEncoder(
        handle_unknown="ignore",
        sparse_output=True,
        min_frequency=5,
    )
    cpe_enc.fit(train_cpe)

    fnames_word = list(word_vec.get_feature_names_out())
    fnames_cpe = [f"cpe:{f}" for f in cpe_enc.get_feature_names_out()]
    feature_names = fnames_word + fnames_cpe

    expected_dim = int(getattr(model, "n_features_in_", len(feature_names)))
    if len(feature_names) != expected_dim:
        raise ValueError(
            f"Feature dimension mismatch: preprocessing produced {len(feature_names)}, "
            f"but frozen model expects {expected_dim}."
        )

    preproc_path = os.path.join(MODELS_DIR, PREPROC_FILE)
    bundle = {
        "artifact_version": "2.0.0",
        "model_version": "1.0.0-LR-Balanced",
        "sklearn_version": sklearn.__version__,
        "word_vec": word_vec,
        "cpe_enc": cpe_enc,
        "feature_names": feature_names,
        "feature_count": len(feature_names),
        "word_feature_count": len(fnames_word),
        "cpe_feature_count": len(fnames_cpe),
        "train_record_count": len(train_recs),
        "created_at": time.time(),
    }
    joblib.dump(bundle, preproc_path, compress=3)

    manifest = {
        "manifest_version": "2.0.0",
        "model_version": "1.0.0-LR-Balanced",
        "sklearn_version": sklearn.__version__,
        "expected_feature_count": expected_dim,
        "classes": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        "artifacts": {
            "model": {
                "filename": MODEL_FILE,
                "sha256": sha256_file(model_path),
                "size_bytes": os.path.getsize(model_path),
            },
            "preprocessing": {
                "filename": PREPROC_FILE,
                "sha256": sha256_file(preproc_path),
                "size_bytes": os.path.getsize(preproc_path),
            },
        },
        "generated_at": time.time(),
    }

    manifest_path = os.path.join(MODELS_DIR, MANIFEST_FILE)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


if __name__ == "__main__":
    info = serialize_preprocessing_artifacts()
    print(json.dumps(info, indent=2))
