from fastapi import APIRouter, Response
from backend.app.observability.metrics import metrics_collector

router = APIRouter()

@router.get("/metrics", include_in_schema=True)
async def get_prometheus_metrics():
    """
    Exposes operational telemetry metrics in Prometheus text exposition format (version 0.0.4).
    """
    content = metrics_collector.get_prometheus_metrics()
    return Response(content=content, media_type="text/plain; version=0.0.4")

@router.get("/metrics/json", include_in_schema=True)
async def get_json_metrics():
    """
    Exposes operational telemetry metrics in JSON format.
    """
    return metrics_collector.get_metrics_json()
