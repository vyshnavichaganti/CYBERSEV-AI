import time
import threading
from typing import Dict, Any, List

class MetricsCollector:
    """
    Thread-safe, in-memory operational metrics collector for CYBERSEV-AI.
    Provides real-time telemetry metrics and Prometheus-compatible text exposition.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self.start_time = time.time()
        
        # Operational Counters
        self.total_requests: int = 0
        self.total_predictions: int = 0
        self.rate_limit_violations: int = 0
        self.validation_failures: int = 0
        
        # Distributions
        self.status_counts: Dict[int, int] = {200: 0, 400: 0, 422: 0, 429: 0, 500: 0}
        self.endpoint_counts: Dict[str, int] = {}
        self.severity_counts: Dict[str, int] = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        self.risk_band_counts: Dict[str, int] = {'LOW': 0, 'MODERATE': 0, 'HIGH': 0, 'CRITICAL': 0}
        self.ssvc_priority_counts: Dict[str, int] = {'ACT': 0, 'ATTEND': 0, 'TRACK*': 0, 'TRACK': 0}
        
        # Latency tracking
        self.latency_sum_ms: float = 0.0
        self.inference_latency_sum_ms: float = 0.0

    def record_request(self, endpoint: str, status_code: int, duration_ms: float):
        with self._lock:
            self.total_requests += 1
            self.status_counts[status_code] = self.status_counts.get(status_code, 0) + 1
            self.endpoint_counts[endpoint] = self.endpoint_counts.get(endpoint, 0) + 1
            self.latency_sum_ms += duration_ms
            
            if status_code == 429:
                self.rate_limit_violations += 1
            elif status_code == 422:
                self.validation_failures += 1

    def record_prediction(self, severity: str, risk_band: str, ssvc_priority: str, inference_ms: float):
        with self._lock:
            self.total_predictions += 1
            if severity in self.severity_counts:
                self.severity_counts[severity] += 1
            if risk_band in self.risk_band_counts:
                self.risk_band_counts[risk_band] += 1
            if ssvc_priority in self.ssvc_priority_counts:
                self.ssvc_priority_counts[ssvc_priority] += 1
            self.inference_latency_sum_ms += inference_ms

    def get_metrics_json(self) -> Dict[str, Any]:
        with self._lock:
            uptime = time.time() - self.start_time
            avg_latency = (self.latency_sum_ms / self.total_requests) if self.total_requests > 0 else 0.0
            avg_inference = (self.inference_latency_sum_ms / self.total_predictions) if self.total_predictions > 0 else 0.0
            
            return {
                "uptime_seconds": round(uptime, 2),
                "total_requests": self.total_requests,
                "total_predictions": self.total_predictions,
                "rate_limit_violations": self.rate_limit_violations,
                "validation_failures": self.validation_failures,
                "avg_request_latency_ms": round(avg_latency, 2),
                "avg_inference_latency_ms": round(avg_inference, 2),
                "status_code_distribution": self.status_counts.copy(),
                "endpoint_distribution": self.endpoint_counts.copy(),
                "severity_distribution": self.severity_counts.copy(),
                "risk_band_distribution": self.risk_band_counts.copy(),
                "ssvc_priority_distribution": self.ssvc_priority_counts.copy()
            }

    def get_prometheus_metrics(self) -> str:
        with self._lock:
            lines: List[str] = [
                "# HELP cybersev_http_requests_total Total HTTP requests received.",
                "# TYPE cybersev_http_requests_total counter",
                f"cybersev_http_requests_total {self.total_requests}",
                "",
                "# HELP cybersev_predictions_total Total ML predictions performed.",
                "# TYPE cybersev_predictions_total counter",
                f"cybersev_predictions_total {self.total_predictions}",
                "",
                "# HELP cybersev_rate_limit_violations_total Total rate limit violations.",
                "# TYPE cybersev_rate_limit_violations_total counter",
                f"cybersev_rate_limit_violations_total {self.rate_limit_violations}",
                "",
                "# HELP cybersev_validation_failures_total Total input validation failures.",
                "# TYPE cybersev_validation_failures_total counter",
                f"cybersev_validation_failures_total {self.validation_failures}",
                ""
            ]
            
            # Severity distribution
            lines.append("# HELP cybersev_predictions_by_severity Predictions grouped by predicted severity class.")
            lines.append("# TYPE cybersev_predictions_by_severity counter")
            for sev, count in self.severity_counts.items():
                lines.append(f'cybersev_predictions_by_severity{{severity="{sev}"}} {count}')
            lines.append("")
            
            # Risk band distribution
            lines.append("# HELP cybersev_predictions_by_risk_band Predictions grouped by contextual risk band.")
            lines.append("# TYPE cybersev_predictions_by_risk_band counter")
            for band, count in self.risk_band_counts.items():
                lines.append(f'cybersev_predictions_by_risk_band{{risk_band="{band}"}} {count}')
            lines.append("")
            
            # SSVC priority distribution
            lines.append("# HELP cybersev_predictions_by_ssvc_priority Predictions grouped by SSVC priority action.")
            lines.append("# TYPE cybersev_predictions_by_ssvc_priority counter")
            for prio, count in self.ssvc_priority_counts.items():
                lines.append(f'cybersev_predictions_by_ssvc_priority{{priority="{prio}"}} {count}')
            lines.append("")
            
            return "\n".join(lines) + "\n"

# Singleton instance
metrics_collector = MetricsCollector()
