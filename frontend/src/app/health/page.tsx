'use client';

import { useEffect, useState } from 'react';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { fetchHealth, fetchReadiness, fetchJsonMetrics } from '@/lib/api';
import { HealthResponse, ReadinessResponse, JsonMetricsResponse } from '@/types/api';
import { Server, CheckCircle2, AlertTriangle, Clock } from 'lucide-react';
import { useAuth } from '@/components/auth/AuthProvider';

export default function HealthPage() {
  const { authStatus } = useAuth();
  const [healthData, setHealthData] = useState<HealthResponse | null>(null);
  const [readinessData, setReadinessData] = useState<ReadinessResponse | null>(null);
  const [metricsData, setMetricsData] = useState<JsonMetricsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    async function loadHealth() {
      try {
        const [h, r, m] = await Promise.all([
          fetchHealth().catch(() => null),
          fetchReadiness().catch(() => null),
          fetchJsonMetrics().catch(() => null),
        ]);
        if (!active) return;
        setHealthData(h);
        setReadinessData(r);
        setMetricsData(m);
        setError(!h ? 'Unable to reach backend /health endpoint.' : null);
      } catch (err: unknown) {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Health probe failed.');
      }
    }
    Promise.resolve().then(() => {
      if (active) void loadHealth();
    });
    const interval = setInterval(() => void loadHealth(), 15000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [authStatus]);

  const checks = readinessData?.readiness_checks || {};
  const dbInfo = readinessData?.details?.database;
  const tiInfo = readinessData?.details?.threat_intelligence;

  const components = [
    {
      name: 'FastAPI Backend API',
      status: healthData?.status === 'healthy' ? 'ONLINE' : 'UNAVAILABLE',
      detail: healthData
        ? `Uvicorn ASGI v${healthData.api_version} (${readinessData?.details?.environment || 'runtime'})`
        : 'Probe unavailable',
    },
    {
      name: 'Database Connectivity',
      status: checks.database_connected ? 'CONNECTED' : 'UNAVAILABLE',
      detail: dbInfo?.connected
        ? `Dialect: ${dbInfo.dialect || 'sql'} • SELECT 1 in ${dbInfo.latency_ms ?? 0} ms`
        : 'Database check failed or pending',
    },
    {
      name: 'Frozen ML Severity Model',
      status: healthData?.model_loaded && checks.pipeline_initialized ? 'READY' : 'UNREADY',
      detail: `Model: ${healthData?.model_version || readinessData?.model_version || 'unavailable'}`,
    },
    {
      name: 'Artifact & Report Storage',
      status: checks.storage_accessible ? 'WRITABLE' : 'UNAVAILABLE',
      detail: 'Controlled organization upload & report store',
    },
    {
      name: 'CISA KEV Catalog',
      status: tiInfo?.kev_loaded ? (tiInfo.kev_is_stale ? 'CACHED/STALE' : 'CACHED') : 'UNAVAILABLE',
      detail: tiInfo?.kev_last_synced_at
        ? `Last synced: ${new Date(tiInfo.kev_last_synced_at).toLocaleString()}`
        : tiInfo?.kev_catalog_released_at
          ? `Catalog released: ${new Date(tiInfo.kev_catalog_released_at).toLocaleDateString()} • Not synced locally yet`
          : 'Not synced locally yet',
    },
    {
      name: 'FIRST EPSS Local Cache',
      status: (tiInfo?.epss_cached_records ?? 0) > 0 ? 'CACHED' : 'UNAVAILABLE',
      detail:
        (tiInfo?.epss_cached_records ?? 0) > 0
          ? `${tiInfo?.epss_cached_records} records • Last checked: ${tiInfo?.epss_last_checked_at ? new Date(tiInfo.epss_last_checked_at).toLocaleString() : 'recorded'}`
          : 'No EPSS records cached yet',
    },
    {
      name: 'NVD API 2.0 Local Cache',
      status: (tiInfo?.nvd_cached_records ?? 0) > 0 ? 'CACHED' : 'UNAVAILABLE',
      detail:
        (tiInfo?.nvd_cached_records ?? 0) > 0
          ? `${tiInfo?.nvd_cached_records} records • Updated: ${tiInfo?.nvd_last_updated_at ? new Date(tiInfo.nvd_last_updated_at).toLocaleString() : 'recorded'}`
          : 'No NVD records cached yet',
    },
    {
      name: 'Contextual Risk & SSVC Engine',
      status: checks.risk_engine_operational ? 'READY' : 'UNAVAILABLE',
      detail: 'Policy-weighted Severity + EPSS + Asset + KEV scoring',
    },
  ];

  const totalReq = metricsData?.total_requests ?? 0;
  const serverErrors = metricsData?.status_code_distribution?.['500'] ?? 0;
  const errorRate = totalReq > 0 ? `${((serverErrors / totalReq) * 100).toFixed(2)}%` : '0.00%';

  const telemetryMetrics = [
    {
      metric: 'Process Uptime',
      value: metricsData ? `${Math.round(metricsData.uptime_seconds)}s` : '—',
      status: metricsData ? 'Live from /api/v1/metrics/json' : 'Awaiting metrics',
    },
    {
      metric: 'Avg HTTP Request Latency',
      value: metricsData ? `${metricsData.avg_request_latency_ms.toFixed(2)} ms` : '—',
      status: metricsData ? `Across ${totalReq} requests` : 'Awaiting metrics',
    },
    {
      metric: 'Avg ML Inference Latency',
      value: metricsData ? `${metricsData.avg_inference_latency_ms.toFixed(2)} ms` : '—',
      status: metricsData ? `Across ${metricsData.total_predictions} predictions` : 'Awaiting metrics',
    },
    {
      metric: 'Total API Requests Served',
      value: metricsData ? String(metricsData.total_requests) : '—',
      status: 'In-process counter',
    },
    {
      metric: 'HTTP 500 Error Rate',
      value: metricsData ? errorRate : '—',
      status: `${serverErrors} server errors / ${metricsData?.rate_limit_violations ?? 0} rate-limited`,
    },
    {
      metric: 'Database Probe Latency',
      value: dbInfo?.latency_ms != null ? `${dbInfo.latency_ms} ms` : '—',
      status: dbInfo?.connected ? 'Verified via SELECT 1' : 'Database offline',
    },
  ];

  return (
    <Shell>
      <div className="space-y-6 max-w-7xl mx-auto">
        <SectionTabs group="system" />
        <div className="border-b border-[#E5E0D4] pb-4">
          <div className="flex items-center gap-2 text-xs font-mono-code text-[#8A6D2B] uppercase mb-1">
            <Server className="w-4 h-4 text-[#8A6D2B]" />
            Administrator & Developer Telemetry
          </div>
          <h2 className="text-2xl font-bold font-mono-code text-[#111111]">
            System Health & Infrastructure
          </h2>
          <p className="text-xs text-[#5E5A52] mt-1 font-sans">
            Real-time operational readiness probes, database connectivity, threat intelligence cache state, and runtime API telemetry from backend probes.
          </p>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-center gap-2 font-mono-code">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="space-y-4">
          <div className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
            Subsystem Operational Probes
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {components.map((comp, idx) => {
              const healthy = ['ONLINE', 'CONNECTED', 'READY', 'WRITABLE', 'CACHED'].includes(
                comp.status
              );
              const warn = comp.status === 'CACHED/STALE';
              return (
                <div key={idx} className="card-cream p-5 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-[#111111] font-mono-code">
                      {comp.name}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono-code font-bold flex items-center gap-1 ${
                        healthy
                          ? 'bg-emerald-50 text-[#18794E] border border-emerald-200'
                          : warn
                            ? 'bg-amber-50 text-amber-800 border border-amber-200'
                            : 'bg-red-50 text-[#B42318] border border-red-200'
                      }`}
                    >
                      {healthy ? (
                        <CheckCircle2 className="w-3 h-3" />
                      ) : (
                        <AlertTriangle className="w-3 h-3" />
                      )}
                      {comp.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#5E5A52] font-mono-code">{comp.detail}</p>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card-cream p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-[#E5E0D4] pb-3">
            <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider flex items-center gap-2">
              <Clock className="w-4 h-4 text-[#8A6D2B]" />
              Live Runtime Telemetry (/api/v1/metrics/json)
            </h3>
            <span className="text-[10px] text-[#5E5A52] font-mono-code">Refreshes every 15s</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {telemetryMetrics.map((bm, idx) => (
              <div
                key={idx}
                className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1 font-mono-code"
              >
                <div className="text-[11px] text-[#5E5A52]">{bm.metric}</div>
                <div className="text-xl font-extrabold text-[#111111]">{bm.value}</div>
                <div className="text-[10px] text-[#5E5A52]">{bm.status}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </Shell>
  );
}
