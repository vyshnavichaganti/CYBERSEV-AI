from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict


class IngestionJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    asset_id: Optional[str] = None
    uploaded_by_user_id: Optional[str] = None
    ingestion_type: str
    source_name: str
    filename: str
    file_hash: str
    file_size_bytes: int
    scan_timestamp: Optional[str] = None
    upload_timestamp: float
    processing_status: str
    total_records: int
    accepted_records: int
    rejected_records: int
    duplicate_records: int
    unresolved_records: int
    error_summary: Optional[str] = None
    processing_duration_ms: Optional[float] = None
    metadata: Dict[str, Any] = {}
    created_at: float
    updated_at: float


class PagedIngestionJobResponse(BaseModel):
    items: List[IngestionJobResponse]
    total: int
    page: int
    page_size: int


class IngestionErrorListResponse(BaseModel):
    scan_id: str
    ingestion_type: str
    processing_status: str
    error_summary: Optional[str] = None
    rejected_records: int
    errors: List[Dict[str, Any]] = []


class SBOMDocumentResponse(BaseModel):
    id: str
    org_id: str
    asset_id: Optional[str] = None
    ingestion_job_id: str
    sbom_format: str
    spec_version: Optional[str] = None
    document_name: Optional[str] = None
    component_count: int
    vulnerable_component_count: int
    unresolved_component_count: int
    metadata: Dict[str, Any] = {}
    created_at: float


class PagedSBOMDocumentResponse(BaseModel):
    items: List[SBOMDocumentResponse]
    total: int
    page: int
    page_size: int


class SBOMComponentResponse(BaseModel):
    id: str
    sbom_id: str
    org_id: str
    asset_id: Optional[str] = None
    name: str
    version: Optional[str] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    ecosystem: Optional[str] = None
    supplier: Optional[str] = None
    license: Optional[str] = None
    dependencies: List[str] = []
    match_status: str
    match_method: Optional[str] = None
    match_confidence: float = 0.0
    resolution_reason: Optional[str] = None
    created_at: float


class PagedSBOMComponentResponse(BaseModel):
    items: List[SBOMComponentResponse]
    total: int
    page: int
    page_size: int
