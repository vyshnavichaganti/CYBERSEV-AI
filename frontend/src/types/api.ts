export type SeverityClass = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type RiskBand = 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
export type SsvcAction = 'ACT' | 'ATTEND' | 'TRACK*' | 'TRACK';

export interface PredictRequest {
  cve_id?: string;
  description: string;
  cpe_vendor?: string;
  cpe_product?: string;
}

export interface PredictResponse {
  cve_id: string;
  predicted_severity: SeverityClass;
  probabilities: Record<SeverityClass, number>;
  confidence: number;
  model_version: string;
  timestamp: string;
}

export interface FeatureContribution {
  feature: string;
  weight: number;
}

export interface ExplainRequest {
  cve_id?: string;
  description: string;
  cpe_vendor?: string;
  cpe_product?: string;
}

export interface ExplainResponse {
  cve_id: string;
  predicted_severity: SeverityClass;
  probabilities: Record<SeverityClass, number>;
  confidence: number;
  supporting_signals: FeatureContribution[];
  counter_signals: FeatureContribution[];
}

export interface RiskRequest {
  predicted_severity: SeverityClass;
  epss_score?: number | null;
  asset_criticality: number;
}

export interface RiskResponse {
  ml_derived_severity: SeverityClass;
  external_epss_score: number | null;
  epss_available?: boolean;
  contextual_asset_criticality: number;
  risk_score: number;
  risk_band: RiskBand;
  risk_components: {
    severity_component: number;
    exploitation_component: number | null;
    asset_component: number;
    risk_score: number;
    risk_band: RiskBand;
    epss_available?: boolean;
    epss_handling?: string;
    missing_signals?: string[];
  };
}

export interface KevInfo {
  is_kev: boolean;
  status: string;
  date_added?: string | null;
  vulnerability_name?: string | null;
  required_action?: string | null;
  due_date?: string | null;
}

export interface SsvcInfo {
  priority: SsvcAction;
  framework: string;
  rationale: string;
  active_exploitation_flag: boolean;
  critical_asset_flag: boolean;
}

export interface PqcCertificate {
  cve_id?: string;
  canonical_report_hash?: string;
  pqc_signature_algorithm?: string;
  digital_signature?: string;
  signed_at_timestamp?: number;
  integrity_verification_status?: string;
  algorithm?: string;
  signature?: string;
  key_id?: string;
}

export interface RemediationUrgency {
  urgency: 'Immediate' | 'Urgent' | 'High' | 'Medium' | 'Planned';
  sla_days: number;
  max_remediation_window_days?: number;
  target_remediation_date?: string;
  rationale: string;
  is_active_threat?: boolean;
  is_production_exposed?: boolean;
  patch_available?: boolean;
}

export interface DelayedImpact {
  cve_id: string;
  urgency: string;
  summary_statement: string;
  impact_statement?: string;
  exposure_factors: string[];
  compensating_control_required: boolean;
  compensating_guidance: string;
}

export interface PrioritizationFactor {
  factor: string;
  impact: string;
  weight_effect: string;
}

export interface PrioritizationExplanation {
  plain_language_summary: string;
  escalating_factors: PrioritizationFactor[];
  mitigating_factors: PrioritizationFactor[];
}

export interface CweDetails {
  cwe_id: string;
  name?: string;
  cwe_name?: string;
  category: string;
  description?: string | null;
  mitigation?: string;
  mitigations?: string[];
}

export interface AnalyzeRequest {
  cve_id: string;
  description: string;
  cpe_vendor?: string;
  cpe_product?: string;
  epss_score?: number | null;
  asset_id?: string;
  asset_criticality?: number;
}

export interface AnalyzeResponse {
  cve_id: string;
  input_metadata: {
    cpe_vendor: string;
    cpe_product: string;
    asset_criticality: number;
  };
  ml_severity_prediction: {
    predicted_severity: SeverityClass;
    confidence: number;
    probabilities: Record<SeverityClass, number>;
    model_version?: string;
  };
  explainability: {
    predicted_severity: SeverityClass;
    probabilities: Record<SeverityClass, number>;
    confidence: number;
    supporting_signals: FeatureContribution[];
    counter_signals: FeatureContribution[];
  };
  exploitation_signals: {
    epss_score: number | null;
    epss_available?: boolean;
    epss_status?: string;
    epss_availability_status?: string;
    epss_source?: string;
    cisa_kev: KevInfo;
  };
  contextual_risk: {
    severity_component: number;
    exploitation_component: number | null;
    asset_component: number;
    risk_score: number;
    risk_band: RiskBand;
    epss_available?: boolean;
    epss_handling?: string;
    missing_signals?: string[];
  };
  ssvc_prioritization: SsvcInfo;
  pqc_audit_certificate?: PqcCertificate;
  remediation_urgency?: RemediationUrgency;
  delayed_remediation_impact?: DelayedImpact;
  prioritization_explanation?: PrioritizationExplanation;
  cwe_details?: CweDetails;
  security_recommendations?: SecurityRecommendation;
  asset_context?: Record<string, unknown>;
}

export interface HealthResponse {
  status: string;
  api_version: string;
  model_loaded: boolean;
  model_version: string;
  timestamp: number;
}

export interface ReadinessResponse {
  status: string;
  readiness_checks: Record<string, boolean>;
  model_version: string;
  details?: {
    environment?: string;
    database?: {
      connected: boolean;
      dialect?: string;
      latency_ms?: number | null;
      error?: string;
    };
    threat_intelligence?: {
      kev_loaded: boolean;
      kev_is_stale: boolean;
      kev_last_synced_at?: string | null;
      kev_catalog_released_at?: string | null;
      kev_catalog_date_status?: string;
      kev_catalog_is_stale?: boolean;
      kev_sync_is_stale?: boolean;
      kev_sync_freshness_status?: string;
      kev_sync_status?: string;
      epss_cached_records?: number;
      epss_last_checked_at?: string | null;
      nvd_cached_records?: number;
      nvd_last_updated_at?: string | null;
    };
  };
}

export interface JsonMetricsResponse {
  uptime_seconds: number;
  total_requests: number;
  total_predictions: number;
  rate_limit_violations: number;
  validation_failures: number;
  avg_request_latency_ms: number;
  avg_inference_latency_ms: number;
  status_code_distribution: Record<string, number>;
  endpoint_distribution: Record<string, number>;
  severity_distribution: Record<string, number>;
  risk_band_distribution: Record<string, number>;
  ssvc_priority_distribution: Record<string, number>;
}

export interface SecurityRecommendation {
  cve_id: string;
  primary_action: {
    title: string;
    description: string;
    status: string;
  };
  primary_action_text?: string;
  compensating_controls: string[];
  cwe_specific_mitigation?: {
    cwe_id: string;
    cwe_name: string;
    category: string;
    technical_mitigations: string[];
  } | null;
  monitoring_guidance: string;
  sla_statement: string;
  patch_status: string;
  threat_alert_level: string;
}

export interface QueueItem {
  id: string;
  cve_id: string;
  description: string;
  predicted_severity: SeverityClass;
  severity_source?: string | null;
  ml_predicted_severity?: SeverityClass | null;
  cvss_score?: number | null;
  epss_score: number | null;
  epss_available?: boolean;
  is_kev: boolean;
  cwe_id?: string | null;
  asset_id: string;
  asset_name: string;
  environment: string;
  internet_facing: boolean;
  asset_criticality: number;
  risk_score: number;
  risk_band: RiskBand;
  priority_rank: number;
  remediation_urgency: 'Immediate' | 'Urgent' | 'High' | 'Medium' | 'Planned';
  max_remediation_window_days: number;
  target_remediation_date: string;
  delayed_remediation_impact: string;
  prioritization_explanation: PrioritizationExplanation;
  primary_recommendation: string;
}

export interface QueueResponse {
  total_count: number;
  items: QueueItem[];
  policy_used: string;
  summary_by_urgency: Record<string, number>;
  generated_at: string;
}

export interface PairwiseComparisonResponse {
  higher_priority_cve: string;
  lower_priority_cve: string;
  comparison_summary: string;
  elevating_factors: string[];
  mitigating_factors: string[];
  policy_rationale: string;
}

export interface AssetRecord {
  asset_id: string;
  org_id?: string;
  asset_name: string;
  asset_type: string;
  hostname?: string | null;
  ip_address?: string | null;
  operating_system?: string | null;
  environment: string;
  criticality: number;
  internet_facing: boolean;
  contains_sensitive_data: boolean;
  business_criticality: string;
  affected_software: string[];
  owner?: string | null;
  owner_team?: string | null;
  business_unit?: string | null;
  location?: string | null;
  description?: string | null;
  tags?: string[];
  patch_available: boolean;
  operating_environment: string;
  composite_exposure_factor: number;
  status?: string;
  vulnerability_count?: number;
  open_findings_count?: number;
  resolved_findings_count?: number;
  closed_findings_count?: number;
  overdue_findings_count?: number;
  kev_findings_count?: number;
  finding_count?: number;
  kev_finding_count?: number;
  max_risk_score?: number | null;
  created_at?: number | null;
  updated_at?: number | null;
  last_discovered_at?: number | null;
  is_simulated_demo_data?: boolean;
}

export interface AssetHistoryEvent {
  id: number;
  action: string;
  timestamp: number;
  user_id?: string | null;
  metadata: Record<string, unknown>;
}

export interface AssetDetailResponse extends AssetRecord {
  scan_count?: number;
  ingestion_job_count?: number;
  sbom_count: number;
  recent_history: AssetHistoryEvent[];
}

export interface PagedAssetResponse {
  items: AssetRecord[];
  total: number;
  page: number;
  page_size: number;
}

export interface AssetCreatePayload {
  asset_id?: string;
  asset_name: string;
  asset_type: string;
  hostname?: string;
  ip_address?: string;
  operating_system?: string;
  environment: string;
  criticality?: number;
  internet_facing: boolean;
  contains_sensitive_data: boolean;
  business_criticality: string;
  affected_software: string[];
  owner?: string;
  owner_team?: string;
  business_unit?: string;
  location?: string;
  description?: string;
  tags: string[];
  patch_available: boolean;
  operating_environment: string;
}

export type AssetUpdatePayload = Partial<AssetCreatePayload> & { status?: 'ACTIVE' | 'ARCHIVED' };

export interface ThreatIntelligenceData {
  cve_id: string;
  epss: {
    score?: number | null;
    epss_score: number | null;
    epss_available?: boolean;
    percentile?: number | null;
    epss_percentile?: number | null;
    date?: string | null;
    source: string;
    status?: string;
    availability_status?: string;
    reason?: string | null;
    note?: string | null;
    cached: boolean;
    is_live_data?: boolean;
    is_stale?: boolean;
  };
  cisa_kev: {
    is_kev: boolean;
    status?: string;
    vendor?: string | null;
    product?: string | null;
    vulnerability_name?: string | null;
    date_added?: string | null;
    due_date?: string | null;
    known_ransomware_campaign_use?: string | null;
    notes?: string | null;
    source: string;
  };
  cwe?: CweDetails | null;
}

export interface CveLookupResponse {
  cve_id: string;
  description: string | null;
  cvss_score: number | null;
  cvss_severity: string | null;
  cpe_vendor: string;
  cpe_product: string;
  vendor?: string;
  product?: string;
  cwe_id?: string | null;
  cwe_ids?: string[];
  affected_cpes?: string[];
  nvd_source?: {
    source?: string;
    availability_status?: string;
    last_updated_at?: string | null;
    is_live_data?: boolean;
    is_stale?: boolean;
  };
}

export interface VerifyAuditResponse {
  verified: boolean;
  status: string;
  algorithm: string;
  canonical_hash: string;
  message: string;
}

export interface AuditLogChainVerificationResponse {
  verified: boolean;
  status: string;
  org_id: string;
  algorithm: string;
  total_records: number;
  signed_records_checked: number;
  legacy_unsigned_records: number;
  tampered_record_ids: number[];
  broken_chain_record_ids: number[];
  missing_key_ids: string[];
}

export interface BenchmarkStrategyMetrics {
  top_10_kev_hit_count: number;
  precision_at_10: number;
  recall_at_10: number;
  precision_at_20: number;
  recall_at_20: number;
  mrr: number;
  ndcg_at_20: number;
  methodology_description: string;
}

export interface BenchmarkResponse {
  sample_size: number;
  ground_truth_source: string;
  strategies_evaluated: string[];
  metrics_summary: Record<string, BenchmarkStrategyMetrics>;
  key_findings: string[];
  limitations: string;
}

export interface UserProfile {
  id: string;
  org_id: string;
  organization_name?: string | null;
  email: string;
  full_name: string;
  role: 'ADMIN' | 'SECURITY_ANALYST' | 'VIEWER';
  is_active: boolean;
  created_at: number;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserProfile;
}

export interface IngestionJob {
  id: string;
  org_id: string;
  asset_id?: string | null;
  uploaded_by_user_id?: string | null;
  ingestion_type: string;
  source_name: string;
  filename: string;
  file_hash: string;
  file_size_bytes: number;
  scan_timestamp?: string | null;
  upload_timestamp: number;
  processing_status: string;
  total_records: number;
  accepted_records: number;
  rejected_records: number;
  duplicate_records: number;
  unresolved_records: number;
  error_summary?: string | null;
  processing_duration_ms?: number | null;
  metadata: Record<string, unknown>;
  created_at: number;
  updated_at: number;
}

export interface PagedIngestionJobResponse {
  items: IngestionJob[];
  total: number;
  page: number;
  page_size: number;
}

export interface IngestionErrorListResponse {
  scan_id: string;
  ingestion_type: string;
  processing_status: string;
  error_summary?: string | null;
  rejected_records: number;
  errors: Array<Record<string, unknown>>;
}

export interface SBOMDocument {
  id: string;
  org_id: string;
  asset_id?: string | null;
  ingestion_job_id: string;
  sbom_format: string;
  spec_version?: string | null;
  document_name?: string | null;
  component_count: number;
  vulnerable_component_count: number;
  unresolved_component_count: number;
  metadata: Record<string, unknown>;
  created_at: number;
}

export interface PagedSBOMDocumentResponse {
  items: SBOMDocument[];
  total: number;
  page: number;
  page_size: number;
}

export interface SBOMComponent {
  id: string;
  sbom_id: string;
  org_id: string;
  asset_id?: string | null;
  name: string;
  version?: string | null;
  purl?: string | null;
  cpe?: string | null;
  ecosystem?: string | null;
  supplier?: string | null;
  license?: string | null;
  dependencies: string[];
  match_status: 'MATCHED_VULNERABLE' | 'MATCHED_CLEAN' | 'UNRESOLVED' | string;
  match_method?: string | null;
  match_confidence: number;
  resolution_reason?: string | null;
  created_at: number;
}

export interface PagedSBOMComponentResponse {
  items: SBOMComponent[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingRecord {
  id: string;
  org_id: string;
  asset_id?: string | null;
  asset_name?: string | null;
  cve_id?: string | null;
  package_name: string;
  package_ecosystem?: string | null;
  installed_version?: string | null;
  fixed_version?: string | null;
  purl?: string | null;
  cpe?: string | null;
  scanner_source: string;
  sources: string[];
  scanner_severity?: string | null;
  title?: string | null;
  description?: string | null;
  cvss_score?: number | null;
  cvss_severity?: string | null;
  cvss_vector?: string | null;
  cwe_ids: string[];
  epss_score?: number | null;
  epss_percentile?: number | null;
  is_kev: boolean;
  ml_predicted_severity?: string | null;
  ml_confidence?: number | null;
  ml_eligibility?: string | null;
  contextual_risk_score?: number | null;
  contextual_risk_band?: string | null;
  remediation_priority?: string | null;
  remediation_urgency?: string | null;
  sla_days?: number | null;
  correlation_confidence: number;
  correlation_method?: string | null;
  status: string;
  scan_id?: string | null;
  assigned_to_user_id?: string | null;
  assignee_name?: string | null;
  owner_team?: string | null;
  remediation_priority_level?: string | null;
  remediation_instructions?: string | null;
  sla_due_at?: number | null;
  sla_remaining_seconds?: number | null;
  sla_is_overdue?: boolean;
  sla_is_paused?: boolean;
  sla_breached?: boolean;
  verified_at?: number | null;
  closed_at?: number | null;
  version?: number;
  first_seen_at: number;
  last_seen_at: number;
  created_at: number;
  updated_at: number;
}

export interface FindingDetail extends FindingRecord {
  explanation: Record<string, unknown>;
  recommendation: Record<string, unknown>;
  provenance: Record<string, unknown>;
  source_references: string[];
  asset_summary?: Record<string, unknown> | null;
}

export interface PagedFindingResponse {
  items: FindingRecord[];
  total: number;
  page: number;
  page_size: number;
}

export interface AssigneeOption {
  id: string;
  full_name: string;
  email: string;
  role: string;
}

export interface RemediationAssignment {
  id: string;
  org_id: string;
  finding_id: string;
  assignee_user_id?: string | null;
  assignee_name?: string | null;
  assigned_by_user_id?: string | null;
  assigned_by_name?: string | null;
  owner_team?: string | null;
  priority_level?: string | null;
  instructions?: string | null;
  due_at?: number | null;
  is_active: boolean;
  created_at: number;
  ended_at?: number | null;
}

export interface RemediationActivity {
  id: string;
  org_id: string;
  finding_id: string;
  actor_user_id?: string | null;
  actor_name?: string | null;
  activity_type: string;
  from_status?: string | null;
  to_status?: string | null;
  summary: string;
  metadata: Record<string, unknown>;
  created_at: number;
}

export interface RemediationComment {
  id: string;
  org_id: string;
  finding_id: string;
  author_user_id?: string | null;
  author_name?: string | null;
  body: string;
  is_internal: boolean;
  created_at: number;
}

export interface RemediationEvidence {
  id: string;
  org_id: string;
  finding_id: string;
  submitted_by_user_id?: string | null;
  submitter_name?: string | null;
  version_number: number;
  previous_evidence_id?: string | null;
  explanation: string;
  remediation_notes?: string | null;
  fixed_version?: string | null;
  reference_urls: string[];
  attachment_filename?: string | null;
  attachment_mime?: string | null;
  attachment_size_bytes?: number | null;
  attachment_sha256?: string | null;
  is_immutable: boolean;
  created_at: number;
}

export interface VerificationRecordItem {
  id: string;
  org_id: string;
  finding_id: string;
  verified_by_user_id?: string | null;
  verifier_name?: string | null;
  method: string;
  outcome: string;
  scan_id?: string | null;
  evidence_ids: string[];
  note: string;
  automated_details?: Record<string, unknown> | null;
  created_at: number;
}

export interface RiskAcceptanceRequestItem {
  id: string;
  org_id: string;
  finding_id: string;
  requested_by_user_id?: string | null;
  requester_name?: string | null;
  risk_owner: string;
  business_justification: string;
  compensating_controls: string;
  supporting_evidence?: string | null;
  review_date?: number | null;
  expires_at: number;
  status: string;
  approver_user_id?: string | null;
  approver_name?: string | null;
  approval_note?: string | null;
  decided_at?: number | null;
  created_at: number;
}

export interface SLAPolicyItem {
  severity_tier: string;
  target_seconds: number;
  escalate_before_seconds: number;
  is_custom: boolean;
  updated_at?: number | null;
}

export interface SLAHistoryItem {
  id: string;
  org_id: string;
  finding_id: string;
  event_type: string;
  old_due_at?: number | null;
  new_due_at?: number | null;
  reason?: string | null;
  actor_user_id?: string | null;
  created_at: number;
}

export interface SLAOverview {
  org_id: string;
  total_tracked: number;
  compliant_count: number;
  approaching_deadline_count: number;
  overdue_count: number;
  breached_count: number;
  paused_count: number;
  compliance_percentage?: number | null;
}

export interface AppNotification {
  id: string;
  org_id: string;
  recipient_user_id: string;
  finding_id?: string | null;
  notification_type: string;
  title: string;
  message: string;
  is_read: boolean;
  read_at?: number | null;
  created_at: number;
}

export interface PagedNotificationResponse {
  items: AppNotification[];
  total: number;
  unread_count: number;
}

export interface RemediationAnalytics {
  org_id: string;
  generated_at: number;
  filters_applied?: Record<string, unknown>;
  total_findings: number;
  total_open_findings: number;
  overdue_findings: number;
  sla_breached_count: number;
  sla_tracked_count: number;
  sla_compliance_percentage?: number | null;
  sla_breach_rate_percentage?: number | null;
  average_time_to_remediation_hours?: number | null;
  mttr_hours?: number | null;
  median_time_to_remediate_hours?: number | null;
  avg_discovery_to_assignment_hours?: number | null;
  avg_assignment_to_verification_hours?: number | null;
  remediation_throughput_resolved?: number;
  verified_fixes_count: number;
  reopened_count: number;
  reopened_finding_rate_percentage?: number | null;
  verification_attempts_count?: number;
  verification_success_rate_percentage?: number | null;
  accepted_risks_count: number;
  false_positives_count: number;
  open_findings_by_age?: Record<string, number>;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  by_risk_band: Record<string, number>;
  risk_reduction_timeseries: Array<{
    date: string;
    discovered_count: number;
    remediated_count: number;
    discovered_risk_sum: number;
    remediated_risk_sum: number;
    cumulative_open_risk_sum: number;
  }>;
  metric_definitions: Record<string, string>;
}

export interface AnalyticsFilters {
  start_ts?: number;
  end_ts?: number;
  severity?: string;
  environment?: string;
  asset_id?: string;
  status?: string;
  assigned_to_user_id?: string;
}

export interface OverviewAnalytics {
  org_id: string;
  generated_at: number;
  total_assets: number;
  active_assets: number;
  assets_by_environment: Record<string, number>;
  total_findings: number;
  open_findings: number;
  critical_findings: number;
  total_critical_findings: number;
  high_risk_findings: number;
  kev_listed_findings: number;
  high_epss_findings: number;
  overdue_remediation_items: number;
  sla_breaches: number;
  verified_fixes: number;
  accepted_risks: number;
  unresolved_findings: number;
  unresolved_sbom_components: number;
  total_ingestion_jobs: number;
  recent_ingestions: Array<{
    id: string;
    ingestion_type: string;
    source_name: string;
    filename: string;
    processing_status: string;
    accepted_records: number;
    duplicate_records: number;
    upload_timestamp: number;
  }>;
  recent_activity: Array<{
    id: string;
    finding_id: string;
    activity_type: string;
    actor_name?: string | null;
    summary: string;
    created_at: number;
  }>;
  data_freshness: {
    timezone: string;
    last_successful_ingestion_at?: number | null;
    last_epss_sync_at?: number | null;
    last_nvd_sync_at?: number | null;
    last_kev_sync_at?: string | null;
    kev_loaded?: boolean;
    kev_sync_status?: string | null;
  };
  metric_definitions: Record<string, { formula: string; notes: string }>;
}

export interface SeverityAnalytics {
  org_id: string;
  total_findings: number;
  severity_distribution: Record<string, number>;
  ml_severity_distribution: Record<string, number>;
  cvss_severity_distribution: Record<string, number>;
  scanner_severity_distribution: Record<string, number>;
  contextual_risk_distribution: Record<string, number>;
  contextual_risk_thresholds: Record<string, string>;
}

export interface RiskTrendsAnalytics {
  org_id: string;
  timezone: string;
  series: Array<{
    date: string;
    new_findings: number;
    resolved_findings: number;
    reopened_findings: number;
    kev_findings: number;
    avg_risk_score?: number | null;
    cumulative_kev_findings: number;
    cumulative_open_estimate: number;
  }>;
}

export interface AssetExposureAnalytics {
  org_id: string;
  total_active_assets: number;
  unmapped_open_findings: number;
  assets_by_type: Record<string, number>;
  assets_by_criticality: Record<string, number>;
  assets_by_environment: Record<string, number>;
  risk_by_environment: Record<
    string,
    {
      asset_count: number;
      open_scored_findings: number;
      avg_risk_score?: number | null;
      max_risk_score?: number | null;
    }
  >;
  critical_production_assets: Array<Record<string, unknown>>;
  asset_exposure_ranking: Array<{
    asset_id: string;
    asset_name: string;
    asset_type: string;
    environment: string;
    business_criticality: string;
    internet_facing: boolean;
    total_findings: number;
    open_findings: number;
    critical_open_findings: number;
    kev_open_findings: number;
    avg_risk_score?: number | null;
    max_risk_score?: number | null;
    exposure_score: number;
  }>;
}

export interface ThreatIntelAnalytics {
  org_id: string;
  total_findings: number;
  kev_exposure_count: number;
  newly_observed_kev_7d: number;
  kev_findings: Array<{
    finding_id: string;
    cve_id?: string | null;
    package_name: string;
    asset_name?: string | null;
    status: string;
    epss_score?: number | null;
    contextual_risk_score?: number | null;
    first_seen_at: number;
  }>;
  epss_distribution: Record<string, number>;
  cvss_distribution: Record<string, number>;
  vulnerabilities_with_known_fix: number;
  vulnerabilities_without_known_fix: number;
  finding_intel_freshness: Record<string, number>;
  upstream_feed_status: Record<string, unknown>;
}

export interface PrioritizationAnalytics {
  org_id: string;
  total_open_evaluated: number;
  ranked_findings: Array<{
    rank: number;
    finding_id: string;
    cve_id?: string | null;
    package_name: string;
    installed_version?: string | null;
    fixed_version?: string | null;
    has_known_fix: boolean;
    status: string;
    contextual_risk_score?: number | null;
    contextual_risk_band?: string | null;
    remediation_priority?: string | null;
    cvss_score?: number | null;
    cvss_severity?: string | null;
    ml_predicted_severity?: string | null;
    ml_confidence?: number | null;
    ml_eligibility?: string | null;
    epss_score?: number | null;
    is_kev: boolean;
    asset_name?: string | null;
    environment?: string | null;
    internet_facing: boolean;
    sla_is_overdue: boolean;
    prioritization_explanation?: {
      plain_language_summary?: string;
      escalating_factors?: Array<{ factor: string; impact: string; weight_effect: string }>;
    };
  }>;
}

export interface SbomAnalytics {
  org_id: string;
  total_sbom_documents: number;
  sbom_formats: Record<string, number>;
  total_components: number;
  components_with_known_cves: number;
  clean_matched_components: number;
  unresolved_components: number;
  vulnerable_by_ecosystem: Record<string, number>;
  components_by_ecosystem: Record<string, number>;
  repeated_vulnerable_dependencies: Array<{
    package_name: string;
    version?: string | null;
    ecosystem: string;
    occurrences: number;
    affected_assets_count: number;
    sbom_documents_count: number;
  }>;
  data_freshness: {
    latest_sbom_ingested_at?: number | null;
    note: string;
  };
}

export interface SecurityPostureBundle {
  overview: OverviewAnalytics;
  severity: SeverityAnalytics;
  risk_trends: RiskTrendsAnalytics;
  assets: AssetExposureAnalytics;
  threat_intelligence: ThreatIntelAnalytics;
}

export interface ReportCatalogueItem {
  report_type: string;
  title: string;
  description: string;
  min_role: string;
  supported_formats: string[];
}

export interface GeneratedReportItem {
  id: string;
  org_id: string;
  schedule_id?: string | null;
  generated_by_user_id?: string | null;
  report_type: string;
  export_format: string;
  title: string;
  filename: string;
  file_hash: string;
  file_size_bytes: number;
  filters: Record<string, unknown>;
  summary: Record<string, unknown>;
  data_freshness: Record<string, unknown>;
  delivery_note?: string | null;
  status: string;
  created_at: number;
}

export interface ReportScheduleItem {
  id: string;
  org_id: string;
  created_by_user_id?: string | null;
  name: string;
  report_type: string;
  export_format: string;
  frequency: string;
  filters: Record<string, unknown>;
  is_enabled: boolean;
  delivery_status: string;
  next_run_at?: number | null;
  last_run_at?: number | null;
  created_at: number;
  updated_at: number;
}

export interface AuditLogEntry {
  id: number;
  org_id?: string | null;
  user_id?: string | null;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  metadata: Record<string, unknown>;
  ip_address?: string | null;
  cve_id?: string | null;
  asset_id?: string | null;
  timestamp: number;
}

export interface PersistedDecisionRecord {
  id: number;
  org_id: string;
  cve_id: string;
  asset_id?: string | null;
  asset_name?: string | null;
  predicted_severity: SeverityClass | string;
  confidence: number;
  risk_score: number;
  risk_band: RiskBand | string;
  priority: SsvcAction | string;
  urgency: string;
  sla_days: number;
  composite_priority_score: number;
  delayed_impact_statement?: string | null;
  created_at: number;
}

export interface ThreatIntelFeedStatus {
  feed: string;
  status: 'LIVE' | 'CACHED' | 'STALE' | 'UNAVAILABLE' | string;
  detail: string;
  last_synced_at?: string | null;
  record_count?: number;
}

export interface ThreatIntelCachedRecord {
  cve_id: string;
  description?: string | null;
  cvss_score?: number | null;
  predicted_severity?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  is_kev: boolean;
  ransomware_use?: string | null;
  source?: string | null;
  status?: string | null;
  fetched_at?: string | null;
  last_checked_at?: number | null;
  is_stale?: boolean;
}

export interface ThreatIntelOverviewResponse {
  org_id: string;
  feeds: ThreatIntelFeedStatus[];
  records: ThreatIntelCachedRecord[];
  org_kev_findings_count: number;
  total_cached_intel_records: number;
}

export interface KevSummaryStatus {
  is_loaded?: boolean;
  loaded?: boolean;
  total_records?: number;
  total_vulnerabilities?: number;
  catalog_version?: string | null;
  date_released?: string | null;
  catalog_released_at?: string | null;
  catalog_date_status?: string | null;
  catalog_is_stale?: boolean;
  last_synced_at?: string | null;
  sync_is_stale?: boolean;
  sync_freshness_status?: string | null;
  sync_status?: string | null;
  last_sync_error?: string | null;
  is_stale?: boolean;
}

export interface KevSyncResponse {
  synced: boolean;
  skipped?: boolean;
  reason?: string | null;
  preserved_existing_catalog?: boolean;
  error?: string | null;
  kev_summary: KevSummaryStatus;
}
