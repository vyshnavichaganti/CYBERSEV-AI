'use client';

import { useState } from 'react';
import { AnalyzeResponse, FeatureContribution } from '@/types/api';
import { getSeverityBadgeBg, getRiskBandColor, getSsvcPriorityColor, getRecommendedActionText } from '@/lib/utils';
import { ShieldAlert, Cpu, Sparkles, AlertOctagon, Lock, Download, PlusCircle, Scale, CheckCircle2, Clock } from 'lucide-react';

interface DecisionResultProps {
  data: AnalyzeResponse;
  onReset?: () => void;
}

export default function DecisionResult({ data, onReset }: DecisionResultProps) {
  const [showTechnical, setShowTechnical] = useState(false);
  const [savedSuccess, setSavedSuccess] = useState(false);

  const ml = data.ml_severity_prediction;
  const risk = data.contextual_risk;
  const ssvc = data.ssvc_prioritization;
  const epssVal = data.exploitation_signals.epss_score;
  const epssAvailable =
    epssVal !== null &&
    epssVal !== undefined &&
    data.exploitation_signals.epss_available !== false;
  const epssAvailabilityLabel =
    data.exploitation_signals.epss_availability_status ||
    data.exploitation_signals.epss_status ||
    'UNAVAILABLE';
  const kev = data.exploitation_signals.cisa_kev;
  const explain = data.explainability;
  const cert = data.pqc_audit_certificate;

  const confidencePct = (ml.confidence * 100).toFixed(1);
  const riskScore100 = (risk.risk_score * 100).toFixed(1);
  const epssText = epssAvailable ? `${(epssVal * 100).toFixed(1)}%` : 'Unavailable';

  const recAction = getRecommendedActionText(
    ssvc.priority,
    ml.predicted_severity,
    epssVal,
    kev.is_kev
  );

  const handleSaveDecision = () => {
    try {
      const existingStr = localStorage.getItem('cybersev_user_decisions');
      const existing = existingStr ? JSON.parse(existingStr) : [];
      const newRecord = {
        ...data,
        recAction,
        saved_at: new Date().toISOString(),
        is_user_generated: true
      };
      // Avoid duplicate CVE ID if already present
      const filtered = existing.filter((item: { cve_id?: string }) => item.cve_id !== data.cve_id);
      localStorage.setItem('cybersev_user_decisions', JSON.stringify([newRecord, ...filtered]));
      setSavedSuccess(true);
      setTimeout(() => setSavedSuccess(false), 3000);
    } catch {
      // LocalStorage access fallback
    }
  };

  const handleExportDecision = () => {
    const jsonStr = JSON.stringify(data, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `decision-${data.cve_id || 'analysis'}.json`;
    a.click();
  };

  return (
    <div className="space-y-8 animate-in fade-in duration-300">
      {/* Top Heading */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#E5E0D4] pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono-code text-[#8A6D2B] tracking-widest uppercase mb-1">
            <Sparkles className="w-4 h-4 text-[#8A6D2B]" />
            CYBERSEV-AI Security Decision
          </div>
          <h2 className="text-2xl font-bold tracking-tight text-[#111111] font-mono-code">
            Security Decision
          </h2>
        </div>

        {onReset && (
          <button
            onClick={onReset}
            className="px-4 py-2 rounded-lg bg-[#FFFFFF] hover:bg-[#F4EFE2] border border-[#E5E0D4] text-xs font-mono-code font-semibold text-[#111111] transition-all shadow-xs"
          >
            ← Analyze Another Vulnerability
          </button>
        )}
      </div>

      {/* 1. TOP SEVERITY SUMMARY CARD */}
      <div className="card-cream p-6 md:p-8 space-y-6 border-l-4 border-l-[#B89A5A]">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 border-b border-[#E5E0D4] pb-6">
          <div className="space-y-2">
            <span className="text-xs font-mono-code text-[#5E5A52] font-bold uppercase tracking-wider block">
              Vulnerability Reference
            </span>
            <span className="text-2xl md:text-3xl font-extrabold font-mono-code text-[#111111]">
              {data.cve_id || 'CVE-ANALYSIS'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <div>
              <span className="text-[11px] font-mono-code text-[#5E5A52] uppercase block mb-1">
                AI Severity
              </span>
              <span className={`text-2xl font-extrabold font-mono-code px-4 py-1.5 rounded-lg shadow-2xs ${getSeverityBadgeBg(ml.predicted_severity)}`}>
                {ml.predicted_severity}
              </span>
            </div>

            <div>
              <span className="text-[11px] font-mono-code text-[#5E5A52] uppercase block mb-1">
                Confidence
              </span>
              <span className="text-2xl font-extrabold font-mono-code text-[#111111]">
                {confidencePct}%
              </span>
            </div>
          </div>
        </div>

        {/* Plain-English Decision Statement */}
        <div className="p-4 rounded-xl bg-[#F4EFE2] border border-[#E5D7B5] space-y-1 text-sm font-sans text-[#111111] leading-relaxed">
          <span className="font-mono-code font-bold text-[#8A6D2B] text-xs uppercase block mb-1">
            Decision Statement
          </span>
          &ldquo;CYBERSEV-AI assesses this vulnerability as <strong className="font-semibold">{ml.predicted_severity}</strong> with {confidencePct}% confidence. Combined with contextual risk ({riskScore100}/100) and exploitation signals ({kev.is_kev ? 'CISA KEV Listed' : epssAvailable ? `EPSS ${epssText}` : `EPSS Unavailable`}), operational priority <strong className="font-semibold">{ssvc.priority}</strong> is assigned: {recAction}&rdquo;
        </div>
      </div>

      {/* 2. DECISION FLOW CHAIN */}
      <div className="card-cream p-6 space-y-4">
        <div className="text-xs font-mono-code text-[#8A6D2B] uppercase tracking-wider font-bold">
          Decision Flow Pipeline
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 text-center">
          <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1.5">
            <div className="text-[10px] font-mono-code text-[#5E5A52] uppercase font-bold">AI SEVERITY</div>
            <div className={`text-xs font-extrabold font-mono-code px-2.5 py-1 rounded inline-block ${getSeverityBadgeBg(ml.predicted_severity)}`}>
              {ml.predicted_severity}
            </div>
          </div>

          <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1.5">
            <div className="text-[10px] font-mono-code text-[#5E5A52] uppercase font-bold">CONTEXTUAL RISK</div>
            <div className={`text-xs font-extrabold font-mono-code px-2.5 py-1 rounded inline-block ${getRiskBandColor(risk.risk_band)}`}>
              {riskScore100} / 100
            </div>
          </div>

          <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1.5">
            <div className="text-[10px] font-mono-code text-[#5E5A52] uppercase font-bold">EXPLOITATION SIGNALS</div>
            <div className="text-xs font-bold font-mono-code text-[#111111]">
              EPSS {epssText} | {kev.is_kev ? 'KEV LISTED' : 'UNLISTED'}
            </div>
          </div>

          <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1.5">
            <div className="text-[10px] font-mono-code text-[#5E5A52] uppercase font-bold">OPERATIONAL PRIORITY</div>
            <div className={`text-xs font-extrabold font-mono-code px-2.5 py-1 rounded inline-block ${getSsvcPriorityColor(ssvc.priority)}`}>
              {ssvc.priority}
            </div>
          </div>

          <div className="p-4 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] space-y-1.5 text-[#8A6D2B]">
            <div className="text-[10px] font-mono-code uppercase font-bold text-[#5E5A52]">RECOMMENDED ACTION</div>
            <div className="text-xs font-mono-code font-bold text-[#111111] truncate">
              {ssvc.priority === 'ACT' ? 'Immediate Remediation' : ssvc.priority === 'ATTEND' ? 'Scheduled Update' : 'Monitor Feeds'}
            </div>
          </div>
        </div>
      </div>

      {/* 3. WHY DID AI SAY THIS? */}
      <div className="card-cream p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#E5E0D4] pb-3">
          <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#8A6D2B]" />
            Why did the model classify this as {ml.predicted_severity}?
          </h3>
          <button
            onClick={() => setShowTechnical(!showTechnical)}
            className="text-xs font-mono-code text-[#8A6D2B] hover:underline font-bold"
          >
            {showTechnical ? '[ Hide Technical Explanation ]' : '[ View Technical Explanation ]'}
          </button>
        </div>

        <p className="text-xs text-[#5E5A52] leading-relaxed font-sans italic">
          &ldquo;The model identified key terms associated with severe impact such as {explain.supporting_signals.slice(0, 3).map((f: FeatureContribution) => `'${f.feature}'`).join(', ')}, elevating the predicted severity.&rdquo;
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="p-4 rounded-lg bg-emerald-50/60 border border-emerald-200 space-y-2">
            <div className="text-xs font-mono-code text-[#18794E] font-bold">Positive contributors (+)</div>
            <div className="flex flex-wrap gap-2">
              {explain.supporting_signals.map((feat: FeatureContribution) => (
                <span key={feat.feature} className="px-2.5 py-1 rounded bg-white border border-emerald-300 text-[#18794E] text-xs font-mono-code shadow-2xs">
                  + {feat.feature}
                </span>
              ))}
            </div>
          </div>

          <div className="p-4 rounded-lg bg-red-50/60 border border-red-200 space-y-2">
            <div className="text-xs font-mono-code text-[#B42318] font-bold">Negative contributors (-)</div>
            <div className="flex flex-wrap gap-2">
              {explain.counter_signals.length > 0 ? (
                explain.counter_signals.map((feat: FeatureContribution) => (
                  <span key={feat.feature} className="px-2.5 py-1 rounded bg-white border border-red-300 text-[#B42318] text-xs font-mono-code shadow-2xs">
                    - {feat.feature}
                  </span>
                ))
              ) : (
                <span className="text-xs text-[#5E5A52] font-mono-code italic">No severity-reducing tokens present.</span>
              )}
            </div>
          </div>
        </div>

        {/* Collapsible Technical Explanation */}
        {showTechnical && (
          <div className="mt-4 p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-3 text-xs font-mono-code text-[#5E5A52]">
            <div className="text-[#111111] font-bold border-b border-[#E5E0D4] pb-2">
              Technical Model Explanation & Vector Coefficients
            </div>
            <div className="space-y-1.5">
              {explain.supporting_signals.map((tf: FeatureContribution) => (
                <div key={tf.feature} className="flex justify-between border-b border-[#F0ECE1] pb-1">
                  <span>feature: <strong className="text-[#111111]">{tf.feature}</strong></span>
                  <span className="text-[#18794E] font-bold">contribution: +{tf.weight.toFixed(4)}</span>
                </div>
              ))}
              {explain.counter_signals.map((tf: FeatureContribution) => (
                <div key={tf.feature} className="flex justify-between border-b border-[#F0ECE1] pb-1">
                  <span>feature: <strong className="text-[#111111]">{tf.feature}</strong></span>
                  <span className="text-[#B42318] font-bold">contribution: {tf.weight.toFixed(4)}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* 4. CONTEXTUAL RISK SECTION */}
      <div className="card-cream p-6 space-y-5">
        <div className="flex items-center justify-between border-b border-[#E5E0D4] pb-3">
          <div className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider flex items-center gap-2">
            <Scale className="w-4 h-4 text-[#8A6D2B]" />
            Contextual Risk
          </div>
          <div className={`px-3 py-1 rounded text-xs font-mono-code font-bold ${getRiskBandColor(risk.risk_band)}`}>
            {riskScore100} / 100 ({risk.risk_band})
          </div>
        </div>

        {/* Visual Risk Equation */}
        <div className="grid grid-cols-1 sm:grid-cols-7 gap-2 items-center text-center font-mono-code text-xs">
          <div className="p-3.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
            <div className="text-[10px] text-[#5E5A52] font-bold">40% SEVERITY</div>
            <div className="text-base font-extrabold text-[#111111] mt-0.5">{ml.predicted_severity}</div>
          </div>
          <div className="text-lg font-bold text-[#8A6D2B]">+</div>
          <div className="p-3.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
            <div className="text-[10px] text-[#5E5A52] font-bold">35% EPSS</div>
            <div className="text-base font-extrabold text-[#111111] mt-0.5">{epssText}</div>
            {!epssAvailable && (
              <div className="text-[9px] text-[#6B6558] mt-0.5">Excluded ({epssAvailabilityLabel})</div>
            )}
          </div>
          <div className="text-lg font-bold text-[#8A6D2B]">+</div>
          <div className="p-3.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
            <div className="text-[10px] text-[#5E5A52] font-bold">25% ASSET CRITICALITY</div>
            <div className="text-base font-extrabold text-[#111111] mt-0.5">{(data.input_metadata.asset_criticality * 100).toFixed(0)}%</div>
          </div>
          <div className="text-lg font-bold text-[#8A6D2B]">=</div>
          <div className="p-3.5 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] text-[#8A6D2B]">
            <div className="text-[10px] text-[#5E5A52] font-bold">CONTEXTUAL RISK</div>
            <div className="text-base font-extrabold mt-0.5">{riskScore100} / 100</div>
          </div>
        </div>

        {/* Scientific Boundary Note */}
        <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-[11px] font-mono-code text-[#5E5A52] leading-relaxed">
          &ldquo;Risk is calculated downstream from the frozen ML severity prediction. EPSS and asset criticality do not modify the ML model prediction.&rdquo;
        </div>
      </div>

      {/* 5. EXPLOITATION INTELLIGENCE */}
      <div className="card-cream p-6 space-y-5">
        <div className="border-b border-[#E5E0D4] pb-3 flex justify-between items-center">
          <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
            Exploitation Intelligence
          </h3>
          <span className="text-[11px] text-[#8A6D2B] font-mono-code">Threat Intelligence Signals</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* EPSS Card */}
          <div className="p-5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-2">
            <div className="flex justify-between items-center text-xs font-mono-code">
              <span className="text-[#111111] font-bold">EPSS</span>
              <span className={`font-extrabold text-lg ${epssAvailable ? 'text-[#8A6D2B]' : 'text-[#5E5A52]'}`}>
                {epssText}
              </span>
            </div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              {epssAvailable
                ? '"Probability signal for exploitation activity in the wild."'
                : `"EPSS score not available (${epssAvailabilityLabel}); not imputed numerically in contextual risk."`}
            </p>
          </div>

          {/* CISA KEV Card */}
          <div className="p-5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-2">
            <div className="flex justify-between items-center text-xs font-mono-code">
              <span className="text-[#111111] font-bold">CISA KEV</span>
              <span className={`px-2.5 py-0.5 rounded font-bold text-xs ${kev.is_kev ? 'bg-red-50 text-[#B42318] border border-red-200' : 'bg-emerald-50 text-[#18794E] border border-emerald-200'}`}>
                {kev.is_kev ? 'KEV LISTED' : 'UNLISTED'}
              </span>
            </div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              {kev.is_kev ? '"Known Exploited Vulnerability in active CISA catalog."' : '"Not currently listed in active CISA KEV catalog."'}
            </p>
          </div>
        </div>

        <div className="text-[11px] font-mono-code text-[#5E5A52]">
          &ldquo;These signals are evaluated downstream and do not influence the frozen ML severity model.&rdquo;
        </div>
      </div>

      {/* 5B. REMEDIATION URGENCY & DELAYED-REMEDIATION IMPACT */}
      <div className="card-cream p-6 border-l-4 border-l-red-500 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E5E0D4] pb-3">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-red-600" />
            <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
              Remediation Urgency & SLA Window
            </h3>
          </div>
          <span className="px-3 py-1 rounded-full text-xs font-mono-code font-bold bg-red-100 text-red-900 border border-red-300">
            {data.remediation_urgency?.urgency || 'Urgent'} Tier ({data.remediation_urgency?.max_remediation_window_days || data.remediation_urgency?.sla_days || 7} Days SLA)
          </span>
        </div>

        <p className="text-xs text-[#5E5A52] leading-relaxed">
          <strong>Urgency Rationale: </strong>
          {data.remediation_urgency?.rationale || 'Expedited remediation required due to contextual threat signals.'}
        </p>

        {/* Delayed Remediation Impact */}
        <div className="p-4 rounded-lg bg-amber-50 border border-amber-200 space-y-2">
          <div className="flex items-center gap-2 text-xs font-bold text-amber-900">
            <AlertOctagon className="w-4 h-4 text-amber-700" />
            <span>Delayed Remediation Impact Analysis</span>
          </div>
          <p className="text-xs text-amber-950 leading-relaxed">
            {data.delayed_remediation_impact?.summary_statement || data.delayed_remediation_impact?.impact_statement || 'Delaying remediation extends the enterprise exposure window under active threat intelligence.'}
          </p>
          {data.delayed_remediation_impact?.compensating_guidance && (
            <div className="pt-2 text-[11px] text-amber-900 border-t border-amber-200 font-medium">
              Compensating Guidance: {data.delayed_remediation_impact.compensating_guidance}
            </div>
          )}
        </div>
      </div>

      {/* 5C. DUAL-LAYER PRIORITIZATION EXPLAINABILITY */}
      {data.prioritization_explanation && (
        <div className="card-cream p-6 space-y-4">
          <div className="border-b border-[#E5E0D4] pb-3 flex justify-between items-center">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-[#8A6D2B]" />
              <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
                Layer 2 Explainability: Prioritization Decomposition
              </h3>
            </div>
            <span className="text-[11px] font-mono-code text-[#8A6D2B]">Auditable Triage Rationale</span>
          </div>

          <p className="text-xs text-[#5E5A52] leading-relaxed">
            {data.prioritization_explanation.plain_language_summary}
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-3.5 rounded-lg bg-red-50/60 border border-red-200 space-y-2">
              <div className="text-[11px] font-mono-code font-bold text-red-900 uppercase">
                Elevating Priority Factors (+Risk)
              </div>
              <ul className="space-y-1.5 text-xs text-red-950">
                {data.prioritization_explanation.escalating_factors?.map((f, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="text-red-600 font-bold">•</span>
                    <div><strong>{f.factor}:</strong> {f.impact}</div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-3.5 rounded-lg bg-emerald-50/60 border border-emerald-200 space-y-2">
              <div className="text-[11px] font-mono-code font-bold text-emerald-900 uppercase">
                Mitigating Priority Factors (-Risk)
              </div>
              <ul className="space-y-1.5 text-xs text-emerald-950">
                {data.prioritization_explanation.mitigating_factors?.map((f, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="text-emerald-600 font-bold">•</span>
                    <div><strong>{f.factor}:</strong> {f.impact}</div>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* 5D. CWE CLASSIFICATION & MITIGATION */}
      {data.cwe_details && (
        <div className="card-cream p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-[#E5E0D4] pb-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#8A6D2B]" />
              <h3 className="text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
                CWE Technical Classification: {data.cwe_details.cwe_id}
              </h3>
            </div>
            <span className="text-[11px] font-mono-code bg-[#F7F4EC] px-2 py-0.5 rounded border border-[#E5E0D4]">
              Category: {data.cwe_details.category}
            </span>
          </div>

          <div className="text-xs text-[#111111] font-medium">
            {data.cwe_details.name}
          </div>

          <p className="text-xs text-[#5E5A52] leading-relaxed">
            {data.cwe_details.description}
          </p>

          <div className="p-3 rounded-md bg-[#F7F4EC] border border-[#E5E0D4] text-xs text-[#111111]">
            <span className="font-semibold text-[#8A6D2B]">Recommended CWE Mitigation: </span>
            {data.cwe_details.mitigation || (data.cwe_details.mitigations && data.cwe_details.mitigations[0])}
          </div>
        </div>
      )}

      {/* 6. OPERATIONAL DECISION & ACTIONS */}
      <div className="card-cream p-6 border-l-4 border-l-[#B89A5A] space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-mono-code font-bold text-[#111111] uppercase tracking-wider">
            <AlertOctagon className="w-4 h-4 text-[#8A6D2B]" />
            SECURITY PRIORITY
          </div>
          <span className={`px-3 py-1 rounded text-xs font-mono-code font-bold ${getSsvcPriorityColor(ssvc.priority)}`}>
            {ssvc.priority}
          </span>
        </div>

        <div className="space-y-1">
          <div className="text-xs font-mono-code text-[#5E5A52]">Recommended Action:</div>
          <p className="text-base font-semibold text-[#111111] leading-relaxed font-sans">
            &ldquo;{recAction}&rdquo;
          </p>
        </div>

        <div className="pt-3 flex flex-wrap items-center gap-3 border-t border-[#E5E0D4]">
          <button
            onClick={handleSaveDecision}
            className="px-4 py-2.5 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-mono-code font-bold hover:bg-[#282828] transition-all flex items-center gap-2 shadow-xs"
          >
            {savedSuccess ? (
              <>
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Decision Saved!</span>
              </>
            ) : (
              <>
                <PlusCircle className="w-4 h-4 text-[#B89A5A]" />
                <span>[ Add to Decisions ]</span>
              </>
            )}
          </button>

          <button
            onClick={handleExportDecision}
            className="px-4 py-2.5 rounded-lg bg-[#FFFFFF] border border-[#E5E0D4] text-[#111111] text-xs font-mono-code font-semibold hover:bg-[#F4EFE2] transition-all flex items-center gap-2"
          >
            <Download className="w-4 h-4 text-[#8A6D2B]" />
            <span>[ Export Decision ]</span>
          </button>

          {onReset && (
            <button
              onClick={onReset}
              className="px-4 py-2.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-[#5E5A52] text-xs font-mono-code font-medium hover:text-[#111111] transition-all"
            >
              [ Analyze Another Vulnerability ]
            </button>
          )}
        </div>
      </div>

      {/* Audit Certificate Stamp */}
      {cert && (
        <div className="card-cream p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs font-mono-code text-[#5E5A52]">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#8A6D2B]" />
            <span>
              Audit Certificate Interface ({cert.pqc_signature_algorithm || cert.algorithm || 'Unknown'})
            </span>
          </div>
          <span className="text-[11px] text-[#8A6D2B]">
            Status: {cert.integrity_verification_status || 'Not verified'} | Hash:{' '}
            {cert.canonical_report_hash ? cert.canonical_report_hash.slice(0, 16) : 'Unavailable'}
            {(cert as { is_post_quantum_signature?: boolean }).is_post_quantum_signature === true
              ? ' | PQC: Verified'
              : ' | PQC: Not verified'}
          </span>
        </div>
      )}
    </div>
  );
}

