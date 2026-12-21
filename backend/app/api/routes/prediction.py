import time
from fastapi import APIRouter, Depends
from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, require_roles
from backend.app.db.models import UserRecord
from backend.app.schemas.prediction import PredictRequest, PredictResponse
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.core.security import validate_no_forbidden_ml_inputs
from backend.app.core.config import settings

router = APIRouter()


@router.post("/predict", response_model=PredictResponse)
async def predict_severity(
    payload: PredictRequest,
    pipeline=Depends(get_inference_pipeline),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    validate_no_forbidden_ml_inputs(payload.model_dump())

    t0 = time.time()
    res = pipeline.predict_advisory(
        desc_text=payload.description,
        cpe_vendor=payload.cpe_vendor,
        cpe_product=payload.cpe_product,
        cve_id=payload.cve_id,
    )
    inf_ms = (time.time() - t0) * 1000.0

    ml_res = res["ml_severity_prediction"]
    from backend.app.observability.metrics import metrics_collector

    metrics_collector.record_prediction(
        severity=ml_res["predicted_severity"],
        risk_band=res.get("contextual_risk", {}).get("risk_band", "LOW"),
        ssvc_priority=res.get("ssvc_prioritization", {}).get("priority", "TRACK"),
        inference_ms=inf_ms,
    )

    return PredictResponse(
        cve_id=payload.cve_id,
        predicted_severity=ml_res["predicted_severity"],
        probabilities=ml_res["probabilities"],
        confidence=ml_res["confidence"],
        model_version=settings.MODEL_VERSION,
        timestamp=str(time.time()),
    )
