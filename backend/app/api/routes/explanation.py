from fastapi import APIRouter, Depends
from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, require_roles
from backend.app.db.models import UserRecord
from backend.app.schemas.explanation import ExplainRequest, ExplainResponse
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.core.security import validate_no_forbidden_ml_inputs

router = APIRouter()


@router.post("/explain", response_model=ExplainResponse)
async def explain_vulnerability(
    payload: ExplainRequest,
    pipeline=Depends(get_inference_pipeline),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    validate_no_forbidden_ml_inputs(payload.model_dump())

    res = pipeline.predict_advisory(
        desc_text=payload.description,
        cpe_vendor=payload.cpe_vendor,
        cpe_product=payload.cpe_product,
        cve_id=payload.cve_id,
    )

    exp = res["explainability"]
    return ExplainResponse(
        cve_id=payload.cve_id,
        predicted_severity=exp["predicted_severity"],
        probabilities=exp["probabilities"],
        confidence=exp["confidence"],
        supporting_signals=exp["supporting_signals"],
        counter_signals=exp["counter_signals"],
    )
