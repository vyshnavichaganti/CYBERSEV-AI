import time
from fastapi import APIRouter, Depends
from backend.app.core.config import settings
from backend.app.dependencies.model import get_inference_pipeline

router = APIRouter()

@router.get("/health")
async def health_check(pipeline=Depends(get_inference_pipeline)):
    return {
        "status": "healthy",
        "api_version": settings.VERSION,
        "model_loaded": pipeline.model is not None,
        "model_version": settings.MODEL_VERSION,
        "timestamp": time.time()
    }
