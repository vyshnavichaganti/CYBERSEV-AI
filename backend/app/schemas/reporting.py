from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ReportCatalogueItem(BaseModel):
    report_type: str
    title: str
    description: str
    min_role: str
    supported_formats: List[str] = ["PDF", "CSV", "JSON"]


class ReportFilters(BaseModel):
    start_ts: Optional[float] = None
    end_ts: Optional[float] = None
    severity: Optional[str] = None
    environment: Optional[str] = None
    asset_id: Optional[str] = None
    status: Optional[str] = None
    assigned_to_user_id: Optional[str] = None


class GenerateReportRequest(BaseModel):
    report_type: str
    export_format: str = "PDF"
    filters: ReportFilters = Field(default_factory=ReportFilters)


class GeneratedReportResponse(BaseModel):
    id: str
    org_id: str
    schedule_id: Optional[str] = None
    generated_by_user_id: Optional[str] = None
    report_type: str
    export_format: str
    title: str
    filename: str
    file_hash: str
    file_size_bytes: int
    filters: Dict[str, Any] = {}
    summary: Dict[str, Any] = {}
    data_freshness: Dict[str, Any] = {}
    delivery_note: Optional[str] = None
    status: str
    created_at: float


class PagedReportHistoryResponse(BaseModel):
    items: List[GeneratedReportResponse]
    total: int
    page: int
    page_size: int


class CreateScheduleRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    report_type: str
    export_format: str = "PDF"
    frequency: str = Field(..., description="WEEKLY, MONTHLY, or ON_DEMAND")
    filters: ReportFilters = Field(default_factory=ReportFilters)
    is_enabled: bool = True


class UpdateScheduleRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=200)
    export_format: Optional[str] = None
    frequency: Optional[str] = None
    is_enabled: Optional[bool] = None
    filters: Optional[ReportFilters] = None


class ReportScheduleResponse(BaseModel):
    id: str
    org_id: str
    created_by_user_id: Optional[str] = None
    name: str
    report_type: str
    export_format: str
    frequency: str
    filters: Dict[str, Any] = {}
    is_enabled: bool
    delivery_status: str
    next_run_at: Optional[float] = None
    last_run_at: Optional[float] = None
    created_at: float
    updated_at: float
