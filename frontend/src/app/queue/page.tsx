'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  ShieldAlert,
  Search,
  ArrowUpDown,
  AlertTriangle,
  ExternalLink,
  ChevronRight,
  Sparkles,
} from 'lucide-react';
import { ApiError, fetchQueue, compareQueueItems } from '@/lib/api';
import { QueueItem, QueueResponse, PairwiseComparisonResponse } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { getSeverityBadgeBg, getRiskBandColor } from '@/lib/utils';
import { useAuth } from '@/components/auth/AuthProvider';

export default function PrioritizationQueuePage() {
  const { authStatus } = useAuth();
  const [queueData, setQueueData] = useState<QueueResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  // Filters
  const [policy, setPolicy] = useState('DEFAULT_ENTERPRISE');
  const [urgencyFilter, setUrgencyFilter] = useState('ALL');
  const [envFilter, setEnvFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  // Selected for Explainability Modal / Pairwise Comparison
  const [selectedItem, setSelectedItem] = useState<QueueItem | null>(null);
  const [compareTargetId, setCompareTargetId] = useState<string>('');
  const [comparisonResult, setComparisonResult] = useState<PairwiseComparisonResponse | null>(null);
  const [comparing, setComparing] = useState(false);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    const run = async () => {
      try {
        const data = await fetchQueue({
          policy,
          urgency: urgencyFilter !== 'ALL' ? urgencyFilter : undefined,
          environment: envFilter !== 'ALL' ? envFilter : undefined,
          is_kev: kevOnly,
        });
        if (!active) return;
        setQueueData(data);
        setError(null);
        setSelectedItem((prev) => prev ?? (data.items.length > 0 ? data.items[0] : null));
      } catch (err: unknown) {
        if (!active) return;
        const st = err instanceof ApiError ? err.status : undefined;
        const msg = err instanceof Error ? err.message : 'Failed to load prioritization queue';
        setError({ msg, status: st });
      } finally {
        if (active) setLoading(false);
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, [authStatus, policy, urgencyFilter, envFilter, kevOnly]);

  async function handleCompare() {
    if (!selectedItem || !compareTargetId) return;
    setComparing(true);
    try {
      const res = await compareQueueItems(selectedItem.id, compareTargetId);
      setComparisonResult(res);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      const msg = err instanceof Error ? err.message : 'Comparison failed';
      setError({ msg: `Pairwise comparison error: ${msg}`, status: st });
    } finally {
      setComparing(false);
    }
  }

  const filteredItems = queueData?.items.filter(item => {
    if (searchQuery.trim() === '') return true;
    const q = searchQuery.toLowerCase();
    return (
      item.cve_id.toLowerCase().includes(q) ||
      item.asset_name.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      (item.cwe_id && item.cwe_id.toLowerCase().includes(q))
    );
  }) || [];

  const getUrgencyBadge = (urgency: string) => {
    switch (urgency) {
      case 'Immediate':
        return 'bg-red-100 text-red-900 border-red-300 font-bold';
      case 'Urgent':
        return 'bg-orange-100 text-orange-900 border-orange-300 font-semibold';
      case 'High':
        return 'bg-amber-100 text-amber-900 border-amber-300 font-semibold';
      case 'Medium':
        return 'bg-blue-100 text-blue-900 border-blue-300 font-medium';
      default:
        return 'bg-zinc-100 text-zinc-800 border-zinc-300 font-medium';
    }
  };

  return (
    <Shell>
      <div className="space-y-6">
        <SectionTabs group="findings" />
        {/* Top Header */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[#E5E0D4]">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono font-semibold text-[#8A6D2B] uppercase tracking-wider">
              <ShieldAlert className="w-4 h-4 text-[#8A6D2B]" />
              Enterprise Remediation Queue & Prioritization
            </div>
            <h1 className="text-2xl font-serif font-bold text-[#111111] mt-1">
              Multi-Vulnerability Triage Backlog
            </h1>
            <p className="text-xs text-[#5E5A52] mt-0.5">
              Policy-configurable risk ranking (Enterprise, Threat-Centric, Asset-Centric, Equal Weights) and pairwise trade-off inspection.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <label className="text-xs font-medium text-[#5E5A52]">Scoring Policy:</label>
            <select
              value={policy}
              onChange={(e) => setPolicy(e.target.value)}
              className="text-xs bg-[#FFFFFF] border border-[#D4CEBF] rounded-lg px-3 py-1.5 font-medium text-[#111111] focus:outline-none focus:ring-1 focus:ring-[#8A6D2B]"
            >
              <option value="DEFAULT_ENTERPRISE">Enterprise Standard (Balanced)</option>
              <option value="THREAT_CENTRIC">Threat-Centric (EPSS + KEV Weighted)</option>
              <option value="ASSET_CENTRIC">Asset-Centric (DMZ & Critical Focus)</option>
              <option value="EQUAL_WEIGHTS">Equal Weights (Baseline Proxy)</option>
            </select>
          </div>
        </div>

        {/* Urgency SLA Metrics Cards */}
        {queueData && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
            {[
              { tier: 'Immediate', label: '2-Day SLA', count: queueData.summary_by_urgency['Immediate'] || 0, color: 'border-red-300 bg-red-50 text-red-950', dot: 'bg-red-600' },
              { tier: 'Urgent', label: '7-Day SLA', count: queueData.summary_by_urgency['Urgent'] || 0, color: 'border-orange-300 bg-orange-50 text-orange-950', dot: 'bg-orange-500' },
              { tier: 'High', label: '14-Day SLA', count: queueData.summary_by_urgency['High'] || 0, color: 'border-amber-300 bg-amber-50 text-amber-950', dot: 'bg-amber-500' },
              { tier: 'Medium', label: '30-Day SLA', count: queueData.summary_by_urgency['Medium'] || 0, color: 'border-blue-300 bg-blue-50 text-blue-950', dot: 'bg-blue-500' },
              { tier: 'Planned', label: '90-Day SLA', count: queueData.summary_by_urgency['Planned'] || 0, color: 'border-zinc-300 bg-zinc-50 text-zinc-950', dot: 'bg-zinc-400' }
            ].map(c => (
              <div 
                key={c.tier} 
                onClick={() => setUrgencyFilter(urgencyFilter === c.tier ? 'ALL' : c.tier)}
                className={`p-3 rounded-lg border cursor-pointer transition-all ${c.color} ${urgencyFilter === c.tier ? 'ring-2 ring-[#8A6D2B] shadow-sm' : 'hover:opacity-90'}`}
              >
                <div className="flex items-center justify-between text-[11px] font-semibold">
                  <span className="flex items-center gap-1.5">
                    <span className={`w-2 h-2 rounded-full ${c.dot}`} />
                    {c.tier}
                  </span>
                  <span className="text-[10px] font-mono opacity-80">{c.label}</span>
                </div>
                <div className="text-xl font-bold font-mono mt-1">
                  {c.count} <span className="text-[11px] font-normal text-zinc-600">vulnerabilities</span>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Filter and Search Bar */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-3 bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg shadow-xs">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#8C867A] absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search CVE ID, asset name, or keywords..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 text-xs bg-[#F7F4EC] border border-[#E5E0D4] rounded-md text-[#111111] focus:outline-none focus:bg-[#FFFFFF]"
            />
          </div>

          <div className="flex items-center gap-2">
            <select
              value={envFilter}
              onChange={(e) => setEnvFilter(e.target.value)}
              className="text-xs bg-[#F7F4EC] border border-[#E5E0D4] rounded-md px-2.5 py-1.5 text-[#111111]"
            >
              <option value="ALL">All Environments</option>
              <option value="Production">Production Only</option>
              <option value="Staging">Staging</option>
              <option value="Development">Development</option>
            </select>

            <label className="flex items-center gap-1.5 text-xs font-medium text-[#111111] cursor-pointer bg-[#F7F4EC] border border-[#E5E0D4] px-2.5 py-1.5 rounded-md">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(e) => setKevOnly(e.target.checked)}
                className="rounded border-[#D4CEBF] text-[#8A6D2B] focus:ring-0"
              />
              <span>CISA KEV Only</span>
            </label>
          </div>
        </div>

        {/* Error Banner */}
        {error && (
          <AuthOrErrorBanner error={error.msg} status={error.status} />
        )}

        {/* Queue Table */}
        <div className="bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg shadow-xs overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#F7F4EC] border-b border-[#E5E0D4] text-[#5E5A52] font-mono uppercase text-[10px]">
                  <th className="py-2.5 px-3 font-semibold">Rank</th>
                  <th className="py-2.5 px-3 font-semibold">Vulnerability</th>
                  <th className="py-2.5 px-3 font-semibold">Threat Signals</th>
                  <th className="py-2.5 px-3 font-semibold">Asset Context</th>
                  <th className="py-2.5 px-3 font-semibold">Risk & Urgency</th>
                  <th className="py-2.5 px-3 font-semibold">Remediation Action</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F0ECE1]">
                {loading ? (
                  <tr>
                    <td colSpan={7} className="py-12 text-center text-xs text-[#8C867A]">
                      Loading prioritized enterprise remediation backlog...
                    </td>
                  </tr>
                ) : filteredItems.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-12 text-center text-xs text-[#8C867A]">
                      No vulnerabilities match the current filter criteria.
                    </td>
                  </tr>
                ) : (
                  filteredItems.map((item) => {
                    const isSelected = selectedItem?.id === item.id;
                    return (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedItem(item)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#FDF9ED]' : 'hover:bg-[#FAF7EE]'
                        }`}
                      >
                        {/* Rank */}
                        <td className="py-3 px-3 font-mono font-bold">
                          <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full text-[11px] ${
                            item.priority_rank <= 2 
                              ? 'bg-red-700 text-white' 
                              : item.priority_rank <= 5 
                              ? 'bg-[#111111] text-[#F7F4EC]' 
                              : 'bg-zinc-200 text-zinc-800'
                          }`}>
                            {item.priority_rank}
                          </span>
                        </td>

                        {/* Vulnerability */}
                        <td className="py-3 px-3">
                          <div className="font-mono font-bold text-[#111111]">{item.cve_id}</div>
                          <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${getSeverityBadgeBg(item.predicted_severity)}`}>
                              {item.severity_source ? `${item.severity_source}: ` : 'ML: '}
                              {item.predicted_severity}
                            </span>
                            {item.ml_predicted_severity && item.ml_predicted_severity !== item.predicted_severity && (
                              <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${getSeverityBadgeBg(item.ml_predicted_severity)}`}>
                                ML: {item.ml_predicted_severity}
                              </span>
                            )}
                            {item.cwe_id && (
                              <span className="font-mono text-[10px] text-zinc-600 bg-zinc-100 px-1 py-0.5 rounded">
                                {item.cwe_id}
                              </span>
                            )}
                          </div>
                        </td>

                        {/* Threat Signals */}
                        <td className="py-3 px-3">
                          {item.epss_score !== null && item.epss_score !== undefined ? (
                            <div className="flex items-center gap-2">
                              <div className="w-16 bg-zinc-200 rounded-full h-1.5 overflow-hidden">
                                <div
                                  className={`h-1.5 rounded-full ${
                                    item.epss_score >= 0.5 ? 'bg-red-600' : item.epss_score >= 0.2 ? 'bg-orange-500' : 'bg-emerald-600'
                                  }`}
                                  style={{ width: `${Math.min(100, item.epss_score * 100)}%` }}
                                />
                              </div>
                              <span className="font-mono text-[10px]">
                                EPSS: {(item.epss_score * 100).toFixed(1)}%
                              </span>
                            </div>
                          ) : (
                            <div className="flex items-center gap-2">
                              <div className="w-16 bg-zinc-200 rounded-full h-1.5 overflow-hidden" />
                              <span className="font-mono text-[10px] text-zinc-600">
                                EPSS: Unavailable
                              </span>
                            </div>
                          )}
                          <div className="mt-1">
                            {item.is_kev ? (
                              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-red-100 text-red-800 border border-red-300">
                                <AlertTriangle className="w-3 h-3 text-red-600" />
                                CISA KEV Exploited
                              </span>
                            ) : (
                              <span className="text-[10px] text-zinc-500">No active KEV</span>
                            )}
                          </div>
                        </td>

                        {/* Asset Context */}
                        <td className="py-3 px-3">
                          <div className="font-medium text-[#111111]">{item.asset_name}</div>
                          <div className="flex items-center gap-1 mt-0.5 text-[10px]">
                            <span className={`px-1.5 py-0.2 rounded font-semibold ${
                              item.environment === 'Production' ? 'bg-purple-100 text-purple-900' : 'bg-zinc-100 text-zinc-700'
                            }`}>
                              {item.environment}
                            </span>
                            {item.internet_facing && (
                              <span className="px-1.5 py-0.2 rounded bg-amber-100 text-amber-900 font-semibold">
                                Public DMZ
                              </span>
                            )}
                          </div>
                        </td>

                        {/* Risk & Urgency */}
                        <td className="py-3 px-3">
                          <div className="flex items-center gap-2 font-mono">
                            <span className="font-bold text-[#111111]">
                              {(item.risk_score * 100).toFixed(1)}
                            </span>
                            <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold ${getRiskBandColor(item.risk_band)}`}>
                              {item.risk_band}
                            </span>
                          </div>
                          <div className="mt-1">
                            <span className={`px-2 py-0.5 rounded-full text-[10px] border ${getUrgencyBadge(item.remediation_urgency)}`}>
                              {item.remediation_urgency} ({item.max_remediation_window_days}d)
                            </span>
                          </div>
                        </td>

                        {/* Remediation Action */}
                        <td className="py-3 px-3 max-w-xs truncate text-[#5E5A52]" title={item.primary_recommendation}>
                          {item.primary_recommendation}
                        </td>

                        {/* Details Action */}
                        <td className="py-3 px-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedItem(item);
                            }}
                            className="text-xs font-semibold text-[#8A6D2B] hover:text-[#5E5A52] inline-flex items-center gap-1"
                          >
                            Explain <ChevronRight className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Dual-Layer Explainability & Pairwise Comparison Section */}
        {selectedItem && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-5 shadow-xs">
            {/* Left Column: Prioritization Explanation (Layer 2) */}
            <div className="space-y-4">
              <div className="flex items-center justify-between pb-2 border-b border-[#F0ECE1]">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-[#8A6D2B]" />
                  <h3 className="font-serif font-bold text-sm text-[#111111]">
                    Prioritization Explanation: {selectedItem.cve_id} (Rank #{selectedItem.priority_rank})
                  </h3>
                </div>
                <span className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold ${getUrgencyBadge(selectedItem.remediation_urgency)}`}>
                  {selectedItem.remediation_urgency} Tier
                </span>
              </div>

              <div className="p-3 bg-[#FAF7EE] border border-[#E5D7B5] rounded-md text-xs text-[#111111] leading-relaxed">
                <strong>Triage Rationale: </strong>
                {selectedItem.prioritization_explanation.plain_language_summary}
              </div>

              {/* Delayed Remediation Impact Box */}
              <div className="p-3 bg-amber-50 border border-amber-200 rounded-md space-y-1">
                <div className="flex items-center gap-1.5 text-xs font-bold text-amber-900">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-700" />
                  Delayed-Remediation Exposure Impact
                </div>
                <p className="text-xs text-amber-950 leading-relaxed">
                  {selectedItem.delayed_remediation_impact}
                </p>
              </div>

              {/* Escalating vs Mitigating Factors */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="space-y-2 p-3 bg-red-50/50 border border-red-200 rounded-md">
                  <div className="font-bold text-red-900 text-[11px] uppercase tracking-wider">
                    Elevating Factors (+Risk)
                  </div>
                  <ul className="space-y-1.5 text-[11px] text-red-950">
                    {selectedItem.prioritization_explanation.escalating_factors.map((f, i) => (
                      <li key={i} className="flex items-start gap-1.5">
                        <span className="text-red-600 font-bold">•</span>
                        <div>
                          <strong>{f.factor}: </strong>{f.impact}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-2 p-3 bg-emerald-50/50 border border-emerald-200 rounded-md">
                  <div className="font-bold text-emerald-900 text-[11px] uppercase tracking-wider">
                    Mitigating Factors (-Risk)
                  </div>
                  <ul className="space-y-1.5 text-[11px] text-emerald-950">
                    {selectedItem.prioritization_explanation.mitigating_factors.map((f, i) => (
                      <li key={i} className="flex items-start gap-1.5">
                        <span className="text-emerald-600 font-bold">•</span>
                        <div>
                          <strong>{f.factor}: </strong>{f.impact}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            {/* Right Column: Pairwise Trade-Off Comparator */}
            <div className="space-y-4 border-t lg:border-t-0 lg:border-l border-[#F0ECE1] lg:pl-6 pt-4 lg:pt-0">
              <div className="flex items-center gap-2 pb-2 border-b border-[#F0ECE1]">
                <ArrowUpDown className="w-4 h-4 text-[#8A6D2B]" />
                <h3 className="font-serif font-bold text-sm text-[#111111]">
                  Pairwise Prioritization Comparator
                </h3>
              </div>

              <p className="text-xs text-[#5E5A52]">
                Explain exactly why <strong>{selectedItem.cve_id}</strong> is ranked higher or lower than another vulnerability in the backlog.
              </p>

              <div className="flex items-center gap-2">
                <select
                  value={compareTargetId}
                  onChange={(e) => setCompareTargetId(e.target.value)}
                  className="flex-1 text-xs bg-[#FAF7EE] border border-[#D4CEBF] rounded-md px-3 py-2 text-[#111111] font-medium"
                >
                  <option value="">-- Select comparison vulnerability --</option>
                  {queueData?.items
                    .filter((item) => item.id !== selectedItem.id)
                    .map((item) => (
                      <option key={item.id} value={item.id}>
                        Rank #{item.priority_rank}: {item.cve_id} on {item.asset_name} ({item.remediation_urgency})
                      </option>
                    ))}
                </select>

                <button
                  onClick={handleCompare}
                  disabled={!compareTargetId || comparing}
                  className="px-3.5 py-2 bg-[#111111] text-[#F7F4EC] rounded-md text-xs font-semibold hover:bg-[#333333] disabled:opacity-50"
                >
                  {comparing ? 'Evaluating...' : 'Compare'}
                </button>
              </div>

              {comparisonResult ? (
                <div className="p-3.5 bg-[#FAF7EE] border border-[#E5D7B5] rounded-md text-xs space-y-2">
                  <div className="font-bold text-[#111111] text-sm flex items-center gap-2">
                    <span className="text-[#8A6D2B]">Trade-Off Decision:</span>
                    <span>{comparisonResult.higher_priority_cve} is prioritized over {comparisonResult.lower_priority_cve}</span>
                  </div>

                  <p className="text-[#5E5A52] leading-relaxed">
                    {comparisonResult.comparison_summary}
                  </p>

                  <div className="pt-2 border-t border-[#E5E0D4] space-y-1">
                    <div className="font-semibold text-zinc-900">Key Distinguishing Rationale:</div>
                    <ul className="list-disc pl-4 space-y-1 text-zinc-800">
                      {comparisonResult.elevating_factors.map((item: string, idx: number) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : (
                <div className="p-6 border border-dashed border-[#D4CEBF] rounded-md text-center text-xs text-[#8C867A]">
                  Select a comparison target to generate the policy trade-off explanation.
                </div>
              )}

              {/* Link to Benchmark Research Evaluation */}
              <div className="pt-2">
                <Link
                  href="/intelligence"
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#8A6D2B] hover:underline"
                >
                  View Empirical 5-Strategy Baseline Benchmark Results (CVSS vs EPSS vs Contextual) <ExternalLink className="w-3.5 h-3.5" />
                </Link>
              </div>
            </div>
          </div>
        )}
      </div>
    </Shell>
  );
}
