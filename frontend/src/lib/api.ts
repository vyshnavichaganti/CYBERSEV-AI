import {
  HealthResponse,
  ReadinessResponse,
  PredictRequest,
  PredictResponse,
  ExplainRequest,
  ExplainResponse,
  RiskRequest,
  RiskResponse,
  AnalyzeRequest,
  AnalyzeResponse,
  QueueResponse,
  PairwiseComparisonResponse,
  AssetRecord,
  AssetDetailResponse,
  AssetCreatePayload,
  AssetUpdatePayload,
  PagedAssetResponse,
  ThreatIntelligenceData,
  BenchmarkResponse,
  VerifyAuditResponse,
  AuditLogChainVerificationResponse,
  CveLookupResponse,
  JsonMetricsResponse,
  AuthTokenResponse,
  UserProfile,
  IngestionJob,
  PagedIngestionJobResponse,
  IngestionErrorListResponse,
  SBOMDocument,
  PagedSBOMDocumentResponse,
  PagedSBOMComponentResponse,
  FindingDetail,
  PagedFindingResponse,
  AssigneeOption,
  RemediationAssignment,
  RemediationActivity,
  RemediationComment,
  RemediationEvidence,
  VerificationRecordItem,
  RiskAcceptanceRequestItem,
  SLAPolicyItem,
  SLAHistoryItem,
  SLAOverview,
  AppNotification,
  PagedNotificationResponse,
  RemediationAnalytics,
  AnalyticsFilters,
  SecurityPostureBundle,
  PrioritizationAnalytics,
  SbomAnalytics,
  ReportCatalogueItem,
  GeneratedReportItem,
  ReportScheduleItem,
  AuditLogEntry,
  PersistedDecisionRecord,
  ThreatIntelOverviewResponse,
  KevSyncResponse,
} from '@/types/api';

export class ApiError extends Error {
  status: number;
  code?: string;
  retryAfterSeconds?: number;
  constructor(message: string, status: number, code?: string, retryAfterSeconds?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const DEFAULT_TIMEOUT_MS = 35000;
const UPLOAD_TIMEOUT_MS = 60000;
const TOKEN_STORAGE_KEY = 'cybersev_access_token';
const LAST_EMAIL_STORAGE_KEY = 'cybersev_last_email';
let currentUserRequest: { token: string | null; promise: Promise<UserProfile> } | null = null;
const inFlightGetRequests = new Map<string, Promise<unknown>>();

export function getApiBaseUrl(): string {
  const configured =
    process.env.NEXT_PUBLIC_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL;
  if (configured && configured.trim()) {
    const normalized = configured.trim().replace(/\/+$/, '');
    if (/^https?:\/\//i.test(normalized) && !/\/api\/v1$/i.test(normalized)) {
      return `${normalized}/api/v1`;
    }
    return normalized;
  }
  if (typeof window !== 'undefined') {
    return '/api/v1';
  }
  const internalUrl = process.env.BACKEND_INTERNAL_URL;
  if (internalUrl && internalUrl.trim() && internalUrl.trim().toLowerCase() !== 'none') {
    const normalizedInternal = internalUrl.trim().replace(/\/+$/, '');
    return /\/api\/v1$/i.test(normalizedInternal)
      ? normalizedInternal
      : `${normalizedInternal}/api/v1`;
  }
  return 'http://127.0.0.1:8000/api/v1';
}

export function getAuthToken(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setAuthToken(token: string): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch {
    // Ignore storage errors
  }
}

export function clearAuthToken(): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

export function getLastSignedInEmail(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(LAST_EMAIL_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setLastSignedInEmail(email: string): void {
  if (typeof window === 'undefined' || !email) return;
  try {
    window.localStorage.setItem(LAST_EMAIL_STORAGE_KEY, email);
  } catch {
    // Ignore storage errors
  }
}

export function clearLastSignedInEmail(): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.removeItem(LAST_EMAIL_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

function buildHeaders(includeJson = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJson) {
    headers['Content-Type'] = 'application/json';
  }
  const token = getAuthToken();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

async function parseErrorPayload(
  res: Response,
  fallback: string
): Promise<{ message: string; code?: string; retryAfterSeconds?: number }> {
  const retryHeader = res.headers.get('Retry-After');
  const retryAfterSeconds =
    retryHeader && /^\d+$/.test(retryHeader) ? Number.parseInt(retryHeader, 10) : undefined;
  const withRetryNotice = (message: string, code?: string) => ({
    message:
      res.status === 429 && !/retry after/i.test(message)
        ? `${message} ${retryAfterSeconds ? `Retry after ${retryAfterSeconds} seconds.` : 'Retry shortly.'}`
        : message,
    code,
    retryAfterSeconds,
  });
  const rawText = await res.text().catch(() => '');
  if (!rawText) {
    return withRetryNotice(fallback);
  }
  try {
    const parsed = JSON.parse(rawText) as {
      detail?: string | Array<{ msg?: string; loc?: Array<string | number> }>;
      error?: { message?: string; code?: string };
      message?: string;
    };
    if (parsed?.error?.message) {
      return withRetryNotice(parsed.error.message, parsed.error.code);
    }
    if (typeof parsed?.detail === 'string' && parsed.detail.trim()) {
      return withRetryNotice(parsed.detail);
    }
    if (Array.isArray(parsed?.detail) && parsed.detail.length > 0) {
      const joined = parsed.detail
        .map((item) => {
          const loc = Array.isArray(item.loc) ? item.loc.join('.') : '';
          return loc ? `${loc}: ${item.msg || 'invalid value'}` : item.msg || 'Validation error';
        })
        .join('; ');
      return withRetryNotice(joined, 'VALIDATION_ERROR');
    }
    if (typeof parsed?.message === 'string' && parsed.message.trim()) {
      return withRetryNotice(parsed.message);
    }
  } catch {
    if (rawText.trim() && !rawText.trim().startsWith('<')) {
      return withRetryNotice(rawText.trim().slice(0, 300));
    }
  }
  return withRetryNotice(fallback);
}

async function executeFetch(
  path: string,
  init: RequestInit = {},
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<Response> {
  const baseUrl = getApiBaseUrl();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${baseUrl}${normalizedPath}`, {
      ...init,
      signal: controller.signal,
    });
    const requestHeaders = new Headers(init.headers);
    if (
      response.status === 401 &&
      requestHeaders.has('Authorization') &&
      typeof window !== 'undefined'
    ) {
      const token = requestHeaders.get('Authorization')?.replace(/^Bearer\s+/i, '');
      window.dispatchEvent(
        new CustomEvent('cybersev:session-expired', { detail: { token } })
      );
    }
    return response;
  } catch (err: unknown) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError(
        `Request timed out after ${Math.round(timeoutMs / 1000)}s waiting for backend API.`,
        504,
        'TIMEOUT'
      );
    }
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError(
      'Unable to reach the CYBERSEV-AI backend API. Verify the API service is running and reachable.',
      0,
      'NETWORK_ERROR'
    );
  } finally {
    clearTimeout(timer);
  }
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  fallback = 'Backend API error',
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<T> {
  const method = (init.method || 'GET').toUpperCase();
  if (method === 'GET') {
    const requestKey = `${path}\n${getAuthToken() || 'anonymous'}`;
    const existingRequest = inFlightGetRequests.get(requestKey);
    if (existingRequest) {
      return existingRequest as Promise<T>;
    }

    const request = requestJsonUncached<T>(path, init, fallback, timeoutMs);
    inFlightGetRequests.set(requestKey, request);
    try {
      return await request;
    } finally {
      if (inFlightGetRequests.get(requestKey) === request) {
        inFlightGetRequests.delete(requestKey);
      }
    }
  }
  return requestJsonUncached<T>(path, init, fallback, timeoutMs);
}

async function requestJsonUncached<T>(
  path: string,
  init: RequestInit = {},
  fallback = 'Backend API error',
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<T> {
  const res = await executeFetch(path, init, timeoutMs);
  if (!res.ok) {
    const parsed = await parseErrorPayload(res, `${fallback}: HTTP ${res.status}`);
    throw new ApiError(parsed.message, res.status, parsed.code, parsed.retryAfterSeconds);
  }
  const raw = await res.text();
  if (!raw) {
    return {} as T;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new ApiError('Invalid JSON payload returned by backend API.', res.status || 502, 'INVALID_JSON');
  }
}

async function requestVoid(
  path: string,
  init: RequestInit = {},
  fallback = 'Backend API error',
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<void> {
  const res = await executeFetch(path, init, timeoutMs);
  if (!res.ok) {
    const parsed = await parseErrorPayload(res, `${fallback}: HTTP ${res.status}`);
    throw new ApiError(parsed.message, res.status, parsed.code, parsed.retryAfterSeconds);
  }
}

async function requestBlob(
  path: string,
  init: RequestInit = {},
  fallback = 'Download failed',
  timeoutMs = UPLOAD_TIMEOUT_MS
): Promise<{ blob: Blob; filename: string }> {
  const res = await executeFetch(path, init, timeoutMs);
  if (!res.ok) {
    const parsed = await parseErrorPayload(res, `${fallback}: HTTP ${res.status}`);
    throw new ApiError(parsed.message, res.status, parsed.code, parsed.retryAfterSeconds);
  }
  const disp = res.headers.get('Content-Disposition') || '';
  const match = disp.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : 'download';
  const blob = await res.blob();
  return { blob, filename };
}

// ---------- Authentication ----------

export async function loginUser(email: string, password: string): Promise<AuthTokenResponse> {
  const data = await requestJson<AuthTokenResponse>(
    '/auth/login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    },
    'Login failed'
  );
  setAuthToken(data.access_token);
  setLastSignedInEmail(data.user.email);
  return data;
}

export async function registerOrganization(payload: {
  organization_name: string;
  email: string;
  full_name: string;
  password: string;
}): Promise<AuthTokenResponse> {
  const data = await requestJson<AuthTokenResponse>(
    '/auth/register',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    'Registration failed'
  );
  setAuthToken(data.access_token);
  setLastSignedInEmail(data.user.email);
  return data;
}

export async function refreshAuthSession(): Promise<AuthTokenResponse> {
  const data = await requestJson<AuthTokenResponse>(
    '/auth/refresh',
    {
      method: 'POST',
      cache: 'no-store',
      headers: buildHeaders(false),
    },
    'Session refresh failed'
  );
  setAuthToken(data.access_token);
  setLastSignedInEmail(data.user.email);
  return data;
}

export async function fetchCurrentUser(): Promise<UserProfile> {
  const token = getAuthToken();
  if (currentUserRequest?.token === token) {
    return currentUserRequest.promise;
  }

  const request = requestJson<UserProfile>(
    '/auth/me',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Auth check failed'
  );
  currentUserRequest = { token, promise: request };
  request.then(
    () => {
      if (currentUserRequest?.promise === request) currentUserRequest = null;
    },
    () => {
      if (currentUserRequest?.promise === request) currentUserRequest = null;
    }
  );
  return request;
}

// ---------- Health & Telemetry ----------

export async function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>(
    '/health',
    { cache: 'no-store' },
    'Health API failed',
    DEFAULT_TIMEOUT_MS
  );
}

export async function fetchReadiness(): Promise<ReadinessResponse> {
  const res = await executeFetch('/ready', { cache: 'no-store' }, DEFAULT_TIMEOUT_MS);
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    const body = (await res.json()) as ReadinessResponse;
    if (res.ok || res.status === 503) {
      return body;
    }
  }
  const parsed = await parseErrorPayload(res, `Readiness API returned ${res.status}`);
  throw new ApiError(parsed.message, res.status, parsed.code);
}

export async function fetchJsonMetrics(): Promise<JsonMetricsResponse> {
  return requestJson<JsonMetricsResponse>(
    '/metrics/json',
    { cache: 'no-store' },
    'Metrics API failed',
    DEFAULT_TIMEOUT_MS
  );
}

// ---------- ML Prediction, Explainability, Risk & CVE ----------

export async function predictSeverity(data: PredictRequest): Promise<PredictResponse> {
  return requestJson<PredictResponse>(
    '/predict',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(data),
    },
    'Predict API error'
  );
}

export async function explainVulnerability(data: ExplainRequest): Promise<ExplainResponse> {
  return requestJson<ExplainResponse>(
    '/explain',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(data),
    },
    'Explain API error'
  );
}

export const explainAdvisory = explainVulnerability;

export async function evaluateRisk(data: RiskRequest): Promise<RiskResponse> {
  return requestJson<RiskResponse>(
    '/risk',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(data),
    },
    'Risk API error'
  );
}

export async function lookupCve(cveId: string): Promise<CveLookupResponse> {
  return requestJson<CveLookupResponse>(
    `/cve/${encodeURIComponent(cveId)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'CVE Lookup failed'
  );
}

export async function analyzeAdvisory(data: AnalyzeRequest): Promise<AnalyzeResponse> {
  return requestJson<AnalyzeResponse>(
    '/analyze',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(data),
    },
    'Analyze API error',
    30000
  );
}

export async function verifyAuditCertificate(data: {
  canonical_report_hash: string;
  digital_signature: string;
  cve_id?: string;
}): Promise<VerifyAuditResponse> {
  return requestJson<VerifyAuditResponse>(
    '/verify-audit',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(data),
    },
    'Verify Audit API error'
  );
}

export async function fetchAuditLogs(params?: {
  action?: string;
  resource_type?: string;
  limit?: number;
}): Promise<AuditLogEntry[]> {
  const query = new URLSearchParams();
  if (params?.action) query.set('action', params.action);
  if (params?.resource_type) query.set('resource_type', params.resource_type);
  if (params?.limit) query.set('limit', String(params.limit));
  const qs = query.toString();
  return requestJson<AuditLogEntry[]>(
    `/audit-logs${qs ? `?${qs}` : ''}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Audit logs API error'
  );
}

export async function verifyAuditLogChain(): Promise<AuditLogChainVerificationResponse> {
  return requestJson<AuditLogChainVerificationResponse>(
    '/audit-logs/verify',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Audit chain verification API error'
  );
}

export async function fetchDecisions(params?: {
  severity?: string;
  priority?: string;
  search?: string;
  limit?: number;
}): Promise<PersistedDecisionRecord[]> {
  const query = new URLSearchParams();
  if (params?.severity) query.set('severity', params.severity);
  if (params?.priority) query.set('priority', params.priority);
  if (params?.search) query.set('search', params.search);
  if (params?.limit) query.set('limit', String(params.limit));
  const qs = query.toString();
  return requestJson<PersistedDecisionRecord[]>(
    `/decisions${qs ? `?${qs}` : ''}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Decisions API error'
  );
}

export async function fetchDecisionById(decisionId: string): Promise<PersistedDecisionRecord> {
  return requestJson<PersistedDecisionRecord>(
    `/decisions/${encodeURIComponent(decisionId)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Decision lookup failed'
  );
}

export async function fetchQueue(params?: {
  policy?: string;
  urgency?: string;
  environment?: string;
  is_kev?: boolean;
}): Promise<QueueResponse> {
  const query = new URLSearchParams();
  if (params?.policy) query.set('policy', params.policy);
  if (params?.urgency) query.set('urgency_filter', params.urgency);
  if (params?.environment) query.set('environment_filter', params.environment);
  if (params?.is_kev) query.set('is_kev_only', 'true');
  return requestJson<QueueResponse>(
    `/queue?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Queue API error'
  );
}

export async function compareQueueItems(
  itemAId: string,
  itemBId: string
): Promise<PairwiseComparisonResponse> {
  return requestJson<PairwiseComparisonResponse>(
    '/queue/compare',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify({ item_a_id: itemAId, item_b_id: itemBId }),
    },
    'Compare API error'
  );
}

export async function fetchThreatIntelligence(
  cveId: string,
  refresh = false
): Promise<ThreatIntelligenceData> {
  return requestJson<ThreatIntelligenceData>(
    `/threat-intelligence/${encodeURIComponent(cveId)}${refresh ? '?refresh=true' : ''}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Threat Intelligence API error',
    25000
  );
}

export async function fetchThreatIntelOverview(): Promise<ThreatIntelOverviewResponse> {
  return requestJson<ThreatIntelOverviewResponse>(
    '/threat-intelligence/overview',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Threat Intelligence overview failed'
  );
}

export async function syncKevCatalog(): Promise<KevSyncResponse> {
  return requestJson<KevSyncResponse>(
    '/threat-intelligence/kev/sync',
    {
      method: 'POST',
      cache: 'no-store',
      headers: buildHeaders(true),
    },
    'CISA KEV synchronization failed',
    30000
  );
}

export async function fetchBenchmarks(): Promise<BenchmarkResponse> {
  return requestJson<BenchmarkResponse>(
    '/prioritization/benchmarks',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Benchmarks API error'
  );
}

// ---------- Assets ----------

export async function fetchAssets(): Promise<AssetRecord[]> {
  return requestJson<AssetRecord[]>(
    '/assets',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Assets API error'
  );
}

export async function fetchAssetsPaged(params?: {
  search?: string;
  environment?: string;
  business_criticality?: string;
  asset_type?: string;
  include_archived?: boolean;
  sort_by?: string;
  page?: number;
  page_size?: number;
}): Promise<PagedAssetResponse> {
  const query = new URLSearchParams();
  if (params?.search) query.set('search', params.search);
  if (params?.environment) query.set('environment', params.environment);
  if (params?.business_criticality) query.set('business_criticality', params.business_criticality);
  if (params?.asset_type) query.set('asset_type', params.asset_type);
  if (params?.include_archived) query.set('include_archived', 'true');
  if (params?.sort_by) query.set('sort_by', params.sort_by);
  if (params?.page) query.set('page', String(params.page));
  if (params?.page_size) query.set('page_size', String(params.page_size));
  return requestJson<PagedAssetResponse>(
    `/assets/paged?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Assets API error'
  );
}

export async function fetchAssetDetail(assetId: string): Promise<AssetDetailResponse> {
  return requestJson<AssetDetailResponse>(
    `/assets/${encodeURIComponent(assetId)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Asset detail error'
  );
}

export async function createAsset(payload: AssetCreatePayload): Promise<AssetRecord> {
  return requestJson<AssetRecord>(
    '/assets',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Create asset failed'
  );
}

export async function updateAsset(
  assetId: string,
  payload: AssetUpdatePayload
): Promise<AssetRecord> {
  return requestJson<AssetRecord>(
    `/assets/${encodeURIComponent(assetId)}`,
    {
      method: 'PATCH',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Update asset failed'
  );
}

export async function archiveAsset(assetId: string): Promise<void> {
  await requestVoid(
    `/assets/${encodeURIComponent(assetId)}`,
    { method: 'DELETE', headers: buildHeaders(false) },
    'Archive asset failed'
  );
}

// ---------- Scans & SBOM Ingestion ----------

export async function uploadTrivyScan(file: File, assetId?: string): Promise<IngestionJob> {
  const form = new FormData();
  form.append('file', file);
  if (assetId) form.append('asset_id', assetId);
  return requestJson<IngestionJob>(
    '/scans/trivy',
    { method: 'POST', headers: buildHeaders(false), body: form },
    'Trivy upload failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function uploadGrypeScan(file: File, assetId?: string): Promise<IngestionJob> {
  const form = new FormData();
  form.append('file', file);
  if (assetId) form.append('asset_id', assetId);
  return requestJson<IngestionJob>(
    '/scans/grype',
    { method: 'POST', headers: buildHeaders(false), body: form },
    'Grype upload failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function fetchScans(params?: {
  ingestion_type?: string;
  status?: string;
  asset_id?: string;
  page?: number;
  page_size?: number;
}): Promise<PagedIngestionJobResponse> {
  const query = new URLSearchParams();
  if (params?.ingestion_type) query.set('ingestion_type', params.ingestion_type);
  if (params?.status) query.set('status', params.status);
  if (params?.asset_id) query.set('asset_id', params.asset_id);
  if (params?.page) query.set('page', String(params.page));
  if (params?.page_size) query.set('page_size', String(params.page_size));
  return requestJson<PagedIngestionJobResponse>(
    `/scans?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Scans API error'
  );
}

export async function fetchScanErrors(scanId: string): Promise<IngestionErrorListResponse> {
  return requestJson<IngestionErrorListResponse>(
    `/scans/${encodeURIComponent(scanId)}/errors`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Scan errors lookup failed'
  );
}

export async function retryScan(scanId: string): Promise<IngestionJob> {
  return requestJson<IngestionJob>(
    `/scans/${encodeURIComponent(scanId)}/retry`,
    { method: 'POST', headers: buildHeaders(false) },
    'Scan retry failed'
  );
}

export async function uploadSbom(file: File, assetId?: string): Promise<IngestionJob> {
  const form = new FormData();
  form.append('file', file);
  if (assetId) form.append('asset_id', assetId);
  return requestJson<IngestionJob>(
    '/sbom/upload',
    { method: 'POST', headers: buildHeaders(false), body: form },
    'SBOM upload failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function fetchSboms(params?: {
  asset_id?: string;
  sbom_format?: string;
  page?: number;
  page_size?: number;
}): Promise<PagedSBOMDocumentResponse> {
  const query = new URLSearchParams();
  if (params?.asset_id) query.set('asset_id', params.asset_id);
  if (params?.sbom_format) query.set('sbom_format', params.sbom_format);
  if (params?.page) query.set('page', String(params.page));
  if (params?.page_size) query.set('page_size', String(params.page_size));
  return requestJson<PagedSBOMDocumentResponse>(
    `/sbom?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'SBOM list failed'
  );
}

export async function fetchSbomDetail(sbomId: string): Promise<SBOMDocument> {
  return requestJson<SBOMDocument>(
    `/sbom/${encodeURIComponent(sbomId)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'SBOM detail failed'
  );
}

export async function fetchSbomComponents(
  sbomId: string,
  params?: { match_status?: string; search?: string; page?: number; page_size?: number }
): Promise<PagedSBOMComponentResponse> {
  const query = new URLSearchParams();
  if (params?.match_status) query.set('match_status', params.match_status);
  if (params?.search) query.set('search', params.search);
  if (params?.page) query.set('page', String(params.page));
  if (params?.page_size) query.set('page_size', String(params.page_size));
  return requestJson<PagedSBOMComponentResponse>(
    `/sbom/${encodeURIComponent(sbomId)}/components?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'SBOM components failed'
  );
}

// ---------- Normalized Findings & Remediation ----------

export async function fetchFindings(params?: {
  search?: string;
  severity?: string;
  asset_id?: string;
  scanner_source?: string;
  cve_id?: string;
  is_kev?: boolean;
  priority?: string;
  status?: string;
  assigned_to_user_id?: string;
  overdue_only?: boolean;
  sort_by?: string;
  page?: number;
  page_size?: number;
}): Promise<PagedFindingResponse> {
  const query = new URLSearchParams();
  if (params?.search) query.set('search', params.search);
  if (params?.severity) query.set('severity', params.severity);
  if (params?.asset_id) query.set('asset_id', params.asset_id);
  if (params?.scanner_source) query.set('scanner_source', params.scanner_source);
  if (params?.cve_id) query.set('cve_id', params.cve_id);
  if (params?.is_kev !== undefined) query.set('is_kev', String(params.is_kev));
  if (params?.priority) query.set('priority', params.priority);
  if (params?.status) query.set('status', params.status);
  if (params?.assigned_to_user_id) query.set('assigned_to_user_id', params.assigned_to_user_id);
  if (params?.overdue_only) query.set('overdue_only', 'true');
  if (params?.sort_by) query.set('sort_by', params.sort_by);
  if (params?.page) query.set('page', String(params.page));
  if (params?.page_size) query.set('page_size', String(params.page_size));
  return requestJson<PagedFindingResponse>(
    `/findings?${query.toString()}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Findings API error'
  );
}

export async function fetchFindingDetail(findingId: string): Promise<FindingDetail> {
  return requestJson<FindingDetail>(
    `/findings/${encodeURIComponent(findingId)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Finding detail failed'
  );
}

export async function assignFindingAsset(
  findingId: string,
  assetId: string | null
): Promise<FindingDetail> {
  return requestJson<FindingDetail>(
    `/findings/${encodeURIComponent(findingId)}/assign-asset`,
    {
      method: 'PATCH',
      headers: buildHeaders(true),
      body: JSON.stringify({ asset_id: assetId }),
    },
    'Asset assignment failed'
  );
}

export async function fetchRemediationAssignees(): Promise<AssigneeOption[]> {
  return requestJson<AssigneeOption[]>(
    '/remediation/assignees',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Assignees lookup failed'
  );
}

export async function assignFinding(
  findingId: string,
  payload: {
    assignee_user_id?: string | null;
    owner_team?: string | null;
    priority_level?: string | null;
    instructions?: string | null;
    due_at?: number | null;
    sla_change_reason?: string | null;
    expected_version?: number;
  }
): Promise<RemediationAssignment> {
  return requestJson<RemediationAssignment>(
    `/findings/${encodeURIComponent(findingId)}/assign`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Assignment failed'
  );
}

export async function fetchAssignmentHistory(
  findingId: string
): Promise<RemediationAssignment[]> {
  return requestJson<RemediationAssignment[]>(
    `/findings/${encodeURIComponent(findingId)}/assignment-history`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Assignment history failed'
  );
}

export async function transitionFinding(
  findingId: string,
  payload: { target_status: string; reason?: string; expected_version?: number }
): Promise<FindingDetail> {
  return requestJson<FindingDetail>(
    `/findings/${encodeURIComponent(findingId)}/transition`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Transition failed'
  );
}

export async function fetchFindingActivity(
  findingId: string
): Promise<RemediationActivity[]> {
  return requestJson<RemediationActivity[]>(
    `/findings/${encodeURIComponent(findingId)}/activity`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Activity lookup failed'
  );
}

export async function fetchFindingComments(
  findingId: string
): Promise<RemediationComment[]> {
  return requestJson<RemediationComment[]>(
    `/findings/${encodeURIComponent(findingId)}/comments`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Comments lookup failed'
  );
}

export async function postFindingComment(
  findingId: string,
  body: string,
  isInternal = true
): Promise<RemediationComment> {
  return requestJson<RemediationComment>(
    `/findings/${encodeURIComponent(findingId)}/comments`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify({ body, is_internal: isInternal }),
    },
    'Post comment failed'
  );
}

export async function fetchFindingEvidence(
  findingId: string
): Promise<RemediationEvidence[]> {
  return requestJson<RemediationEvidence[]>(
    `/findings/${encodeURIComponent(findingId)}/evidence`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Evidence lookup failed'
  );
}

export async function submitFindingEvidence(
  findingId: string,
  payload: {
    explanation: string;
    remediation_notes?: string;
    fixed_version?: string;
    reference_urls?: string;
    previous_evidence_id?: string;
    submit_for_verification?: boolean;
    file?: File | null;
  }
): Promise<RemediationEvidence> {
  const form = new FormData();
  form.append('explanation', payload.explanation);
  if (payload.remediation_notes) form.append('remediation_notes', payload.remediation_notes);
  if (payload.fixed_version) form.append('fixed_version', payload.fixed_version);
  if (payload.reference_urls) form.append('reference_urls', payload.reference_urls);
  if (payload.previous_evidence_id) form.append('previous_evidence_id', payload.previous_evidence_id);
  form.append('submit_for_verification', String(payload.submit_for_verification ?? true));
  if (payload.file) form.append('file', payload.file);
  return requestJson<RemediationEvidence>(
    `/findings/${encodeURIComponent(findingId)}/evidence`,
    { method: 'POST', headers: buildHeaders(false), body: form },
    'Evidence submission failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function fetchVerificationHistory(
  findingId: string
): Promise<VerificationRecordItem[]> {
  return requestJson<VerificationRecordItem[]>(
    `/findings/${encodeURIComponent(findingId)}/verification-history`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Verification history failed'
  );
}

export async function verifyFinding(
  findingId: string,
  payload: {
    method: 'SCANNER' | 'MANUAL';
    outcome?: string;
    scan_id?: string;
    evidence_ids?: string[];
    note: string;
    expected_version?: number;
  }
): Promise<VerificationRecordItem> {
  return requestJson<VerificationRecordItem>(
    `/findings/${encodeURIComponent(findingId)}/verify`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Verification failed'
  );
}

export async function fetchRiskAcceptances(
  findingId: string
): Promise<RiskAcceptanceRequestItem[]> {
  return requestJson<RiskAcceptanceRequestItem[]>(
    `/findings/${encodeURIComponent(findingId)}/risk-acceptance`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Risk acceptance lookup failed'
  );
}

export async function requestRiskAcceptance(
  findingId: string,
  payload: {
    risk_owner: string;
    business_justification: string;
    compensating_controls: string;
    supporting_evidence?: string;
    expires_at: number;
    review_date?: number;
  }
): Promise<RiskAcceptanceRequestItem> {
  return requestJson<RiskAcceptanceRequestItem>(
    `/findings/${encodeURIComponent(findingId)}/risk-acceptance`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Risk acceptance request failed'
  );
}

export async function decideRiskAcceptance(
  findingId: string,
  requestId: string,
  decision: 'approve' | 'reject',
  approval_note?: string
): Promise<RiskAcceptanceRequestItem> {
  return requestJson<RiskAcceptanceRequestItem>(
    `/findings/${encodeURIComponent(findingId)}/risk-acceptance/${encodeURIComponent(requestId)}/${decision}`,
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify({ approval_note }),
    },
    'Risk acceptance decision failed'
  );
}

// ---------- SLA & Notifications ----------

export async function fetchSlaPolicies(): Promise<SLAPolicyItem[]> {
  return requestJson<SLAPolicyItem[]>(
    '/sla/policies',
    { cache: 'no-store', headers: buildHeaders(false) },
    'SLA policies failed'
  );
}

export async function fetchSlaOverview(): Promise<SLAOverview> {
  return requestJson<SLAOverview>(
    '/sla/overview',
    { cache: 'no-store', headers: buildHeaders(false) },
    'SLA overview failed'
  );
}

export async function fetchFindingSlaHistory(findingId: string): Promise<SLAHistoryItem[]> {
  return requestJson<SLAHistoryItem[]>(
    `/findings/${encodeURIComponent(findingId)}/sla-history`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'SLA history failed'
  );
}

export async function fetchNotifications(
  unreadOnly = false
): Promise<PagedNotificationResponse> {
  return requestJson<PagedNotificationResponse>(
    `/notifications?unread_only=${unreadOnly ? 'true' : 'false'}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Notifications failed'
  );
}

export async function markNotificationRead(id: string): Promise<AppNotification> {
  return requestJson<AppNotification>(
    `/notifications/${encodeURIComponent(id)}/read`,
    { method: 'PATCH', headers: buildHeaders(false) },
    'Mark notification read failed'
  );
}

// ---------- Analytics & Reporting ----------

function buildFilterQuery(filters?: AnalyticsFilters): string {
  const query = new URLSearchParams();
  if (filters?.start_ts !== undefined) query.set('start_ts', String(filters.start_ts));
  if (filters?.end_ts !== undefined) query.set('end_ts', String(filters.end_ts));
  if (filters?.severity) query.set('severity', filters.severity);
  if (filters?.environment) query.set('environment', filters.environment);
  if (filters?.asset_id) query.set('asset_id', filters.asset_id);
  if (filters?.status) query.set('status', filters.status);
  if (filters?.assigned_to_user_id) query.set('assigned_to_user_id', filters.assigned_to_user_id);
  const s = query.toString();
  return s ? `?${s}` : '';
}

export async function fetchRemediationAnalytics(
  filters?: AnalyticsFilters
): Promise<RemediationAnalytics> {
  return requestJson<RemediationAnalytics>(
    `/analytics/remediation${buildFilterQuery(filters)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Remediation analytics failed',
    25000
  );
}

export async function fetchSecurityPosture(
  filters?: AnalyticsFilters
): Promise<SecurityPostureBundle> {
  return requestJson<SecurityPostureBundle>(
    `/analytics/security-posture${buildFilterQuery(filters)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Security posture analytics failed',
    25000
  );
}

export async function fetchPrioritizationAnalytics(
  filters?: AnalyticsFilters
): Promise<PrioritizationAnalytics> {
  return requestJson<PrioritizationAnalytics>(
    `/analytics/prioritization${buildFilterQuery(filters)}`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Prioritization analytics failed',
    25000
  );
}

export async function fetchSbomAnalytics(): Promise<SbomAnalytics> {
  return requestJson<SbomAnalytics>(
    '/analytics/sbom',
    { cache: 'no-store', headers: buildHeaders(false) },
    'SBOM analytics failed',
    25000
  );
}

export async function fetchReportCatalogue(): Promise<ReportCatalogueItem[]> {
  return requestJson<ReportCatalogueItem[]>(
    '/reports',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Report catalogue failed'
  );
}

export async function generateReport(payload: {
  report_type: string;
  export_format: string;
  filters?: AnalyticsFilters;
}): Promise<GeneratedReportItem> {
  return requestJson<GeneratedReportItem>(
    '/reports/generate',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Report generation failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function fetchReportHistory(): Promise<{
  items: GeneratedReportItem[];
  total: number;
}> {
  return requestJson<{ items: GeneratedReportItem[]; total: number }>(
    '/reports/history?page=1&page_size=50',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Report history failed'
  );
}

export async function downloadReportBlob(
  reportId: string
): Promise<{ blob: Blob; filename: string }> {
  return requestBlob(
    `/reports/${encodeURIComponent(reportId)}/download`,
    { headers: buildHeaders(false) },
    'Report download failed'
  );
}

export async function fetchReportSchedules(): Promise<ReportScheduleItem[]> {
  return requestJson<ReportScheduleItem[]>(
    '/reports/schedules',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Schedules lookup failed'
  );
}

export async function createReportSchedule(payload: {
  name: string;
  report_type: string;
  export_format: string;
  frequency: string;
  filters?: AnalyticsFilters;
  is_enabled?: boolean;
}): Promise<ReportScheduleItem> {
  return requestJson<ReportScheduleItem>(
    '/reports/schedules',
    {
      method: 'POST',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Schedule creation failed'
  );
}

export async function updateReportSchedule(
  scheduleId: string,
  payload: { is_enabled?: boolean; frequency?: string; export_format?: string }
): Promise<ReportScheduleItem> {
  return requestJson<ReportScheduleItem>(
    `/reports/schedules/${encodeURIComponent(scheduleId)}`,
    {
      method: 'PATCH',
      headers: buildHeaders(true),
      body: JSON.stringify(payload),
    },
    'Schedule update failed'
  );
}

export async function deleteReportSchedule(scheduleId: string): Promise<void> {
  await requestVoid(
    `/reports/schedules/${encodeURIComponent(scheduleId)}`,
    { method: 'DELETE', headers: buildHeaders(false) },
    'Schedule delete failed'
  );
}

export async function runReportScheduleNow(scheduleId: string): Promise<GeneratedReportItem> {
  return requestJson<GeneratedReportItem>(
    `/reports/schedules/${encodeURIComponent(scheduleId)}/run`,
    { method: 'POST', headers: buildHeaders(false) },
    'Run schedule failed',
    UPLOAD_TIMEOUT_MS
  );
}

export async function fetchScheduleHistory(
  scheduleId: string
): Promise<GeneratedReportItem[]> {
  return requestJson<GeneratedReportItem[]>(
    `/reports/schedules/${encodeURIComponent(scheduleId)}/history`,
    { cache: 'no-store', headers: buildHeaders(false) },
    'Schedule history failed'
  );
}

export async function fetchModelsOverview(): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>(
    '/models',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Models API error'
  );
}

export async function fetchModelsComparison(): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>(
    '/models/comparison',
    { cache: 'no-store', headers: buildHeaders(false) },
    'Models Comparison API error'
  );
}
