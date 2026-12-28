'use client';

import { useEffect, useState } from 'react';
import { Search, Sparkles, AlertCircle, RefreshCw, Download } from 'lucide-react';
import { AnalyzeRequest, AnalyzeResponse, AssetRecord } from '@/types/api';
import { analyzeAdvisory, fetchAssetsPaged, lookupCve } from '@/lib/api';
import { useAuth } from '@/components/auth/AuthProvider';

interface AnalysisFormProps {
  onAnalysisComplete: (result: AnalyzeResponse) => void;
}

export default function AnalysisForm({ onAnalysisComplete }: AnalysisFormProps) {
  const { authStatus } = useAuth();
  const [analysisMode, setAnalysisMode] = useState<'vulnerability' | 'security_log' | 'network_traffic'>('vulnerability');
  const [cveId, setCveId] = useState('CVE-2023-25690');
  const [description, setDescription] = useState(
    'A vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code via an HTTP/2 proxy request splitting flaw.'
  );
  const [cpeVendor, setCpeVendor] = useState('apache');
  const [cpeProduct, setCpeProduct] = useState('http_server');
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [assetCriticality, setAssetCriticality] = useState<number>(0.90);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    fetchAssetsPaged({ page: 1, page_size: 100 })
      .then((res) => {
        if (active) setAssets(res.items);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [authStatus]);

  const [isLoading, setIsLoading] = useState(false);
  const [isFetchingCve, setIsFetchingCve] = useState(false);
  const [cveLoadStatus, setCveLoadStatus] = useState<string | null>(null);
  const [currentStep, setCurrentStep] = useState<number>(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const pipelineSteps = [
    '01 INGEST: Processing advisory input text',
    '02 PREDICT: Running frozen ML severity inference',
    '03 EXPLAIN: Generating linear feature attributions',
    '04 ENRICH: Fetching FIRST EPSS & CISA KEV feeds',
    '05 ASSESS RISK: Computing contextual 0–100 risk score',
    '06 PRIORITIZE: Mapping SSVC operational priority tier',
    '07 RECOMMEND: Formulating security action guidance'
  ];

  const handleLoadCve = async () => {
    if (!cveId.trim()) return;
    setCveLoadStatus(null);
    setErrorMsg(null);
    setIsFetchingCve(true);
    try {
      const data = await lookupCve(cveId.trim());
      if (data.description) setDescription(data.description);
      const resolvedVendor = data.cpe_vendor || data.vendor;
      const resolvedProduct = data.cpe_product || data.product;
      if (resolvedVendor) setCpeVendor(resolvedVendor);
      if (resolvedProduct) setCpeProduct(resolvedProduct);
      const sourceLabel = data.nvd_source?.availability_status || 'LOADED';
      if (!data.description) {
        setCveLoadStatus(`[${sourceLabel}] CVE ${data.cve_id || cveId} metadata unavailable; enter advisory description manually.`);
      } else {
        setCveLoadStatus(`[${sourceLabel}] Loaded metadata for ${data.cve_id || cveId} (${resolvedVendor || 'unknown'}/${resolvedProduct || 'unknown'}).`);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to fetch CVE details from backend.';
      setCveLoadStatus(`[LOOKUP ERROR] ${msg}`);
    } finally {
      setIsFetchingCve(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!description.trim()) return;

    setErrorMsg(null);
    setIsLoading(true);
    setCurrentStep(0);

    const stepInterval = setInterval(() => {
      setCurrentStep((prev) => (prev < 6 ? prev + 1 : prev));
    }, 250);

    try {
      const payload: AnalyzeRequest = {
        cve_id: cveId || 'CVE-2023-25690',
        description,
        cpe_vendor: cpeVendor,
        cpe_product: cpeProduct,
        asset_id: selectedAssetId || undefined,
        asset_criticality: selectedAssetId ? undefined : assetCriticality
      };

      const res = await analyzeAdvisory(payload);
      clearInterval(stepInterval);
      setCurrentStep(6);
      setTimeout(() => {
        setIsLoading(false);
        onAnalysisComplete(res);
      }, 200);
    } catch (err: unknown) {
      clearInterval(stepInterval);
      setIsLoading(false);
      const msg = err instanceof Error ? err.message : '';
      setErrorMsg(
        msg || 'Failed to connect to CYBERSEV-AI backend API. Please verify backend server is running.'
      );
    }
  };

  return (
    <div className="space-y-6">
      {/* Heading & Subheading */}
      <div className="border-b border-[#E5E0D4] pb-4">
        <h2 className="text-2xl font-bold font-mono-code text-[#111111] flex items-center gap-2">
          <Search className="w-5 h-5 text-[#8A6D2B]" />
          Analyze a Cyber Threat
        </h2>
        <p className="text-xs text-[#5E5A52] mt-1 font-sans">
          Select input modality and enter threat information to generate an explainable security decision.
        </p>
      </div>

      {/* Input Mode Selector */}
      <div className="flex flex-wrap gap-2 text-xs font-mono-code">
        <button
          type="button"
          onClick={() => setAnalysisMode('vulnerability')}
          className={`px-4 py-2 rounded-lg font-bold border transition-all ${analysisMode === 'vulnerability'
            ? 'bg-[#111111] text-[#F7F4EC] border-[#111111] shadow-2xs'
            : 'bg-[#FFFFFF] text-[#5E5A52] border-[#E5E0D4] hover:border-[#B89A5A]'
            }`}
        >
          [ Vulnerability / CVE Analysis ] <span className="text-[10px] text-[#B89A5A] font-bold">PROD MODEL</span>
        </button>

        <button
          type="button"
          onClick={() => setAnalysisMode('security_log')}
          className={`px-4 py-2 rounded-lg font-bold border transition-all ${analysisMode === 'security_log'
            ? 'bg-[#111111] text-[#F7F4EC] border-[#111111] shadow-2xs'
            : 'bg-[#FFFFFF] text-[#5E5A52] border-[#E5E0D4] hover:border-[#B89A5A]'
            }`}
        >
          [ Security Log Analysis ] <span className="text-[10px] text-[#8A6D2B]">EXPERIMENTAL</span>
        </button>

        <button
          type="button"
          onClick={() => setAnalysisMode('network_traffic')}
          className={`px-4 py-2 rounded-lg font-bold border transition-all ${analysisMode === 'network_traffic'
            ? 'bg-[#111111] text-[#F7F4EC] border-[#111111] shadow-2xs'
            : 'bg-[#FFFFFF] text-[#5E5A52] border-[#E5E0D4] hover:border-[#B89A5A]'
            }`}
        >
          [ Network / Attack Event ] <span className="text-[10px] text-[#8A6D2B]">EXPERIMENTAL</span>
        </button>
      </div>

      {/* Experimental Mode Disclaimer Card */}
      {analysisMode !== 'vulnerability' && (
        <div className="card-cream p-6 space-y-3 border-l-4 border-l-[#8A6D2B]">
          <div className="flex items-center gap-2 text-xs font-mono-code font-bold text-[#8A6D2B]">
            <AlertCircle className="w-4 h-4" />
            <span>Mode: {analysisMode === 'security_log' ? 'Security Log Analysis' : 'Network Traffic / Attack Event'} (Experimental)</span>
          </div>
          <p className="text-xs text-[#5E5A52] font-sans leading-relaxed">
            <strong className="text-[#111111]">Labeled Dataset & Dedicated Model Required:</strong> The current production model (<code className="bg-[#FFFFFF] px-1 rounded">exp3_lr_combined_balanced</code>) is trained strictly on vulnerability disclosure text and CPE metadata at disclosure time (t=0). To analyze raw security logs or packet capture streams, a dedicated model must be trained on labeled log/network telemetry.
          </p>
          <div className="pt-2 flex gap-3">
            <button
              type="button"
              onClick={() => setAnalysisMode('vulnerability')}
              className="px-3 py-1.5 rounded bg-[#111111] text-[#F7F4EC] font-mono-code font-bold text-xs hover:bg-[#282828]"
            >
              Switch to Vulnerability / CVE Mode
            </button>
          </div>
        </div>
      )}

      {/* Main Input Card */}
      {analysisMode === 'vulnerability' && (
      <div className="card-cream p-6 md:p-8 space-y-6">
        <form onSubmit={handleSubmit} className="space-y-6">
          {/* CVE Lookup Bar */}
          <div className="flex flex-col md:flex-row gap-3 items-end">
            <div className="flex-1 space-y-1">
              <label htmlFor="cveId" className="text-xs font-mono-code font-bold text-[#111111]">
                CVE ID Lookup:
              </label>
              <input
                id="cveId"
                type="text"
                value={cveId}
                onChange={(e) => setCveId(e.target.value)}
                placeholder="e.g. CVE-2023-25690"
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-2.5 text-xs font-mono-code text-[#111111] focus:outline-none focus:border-[#B89A5A]"
              />
            </div>
            <button
              type="button"
              onClick={handleLoadCve}
              disabled={isFetchingCve || !cveId.trim()}
              className="px-4 py-2.5 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] text-[#8A6D2B] font-mono-code font-bold text-xs hover:bg-[#EBDFA8] transition-all flex items-center gap-1.5 disabled:opacity-50"
            >
              {isFetchingCve ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#8A6D2B]" />
              ) : (
                <Download className="w-3.5 h-3.5 text-[#8A6D2B]" />
              )}
              <span>[ LOAD CVE ]</span>
            </button>
          </div>

          {cveLoadStatus && (
            <div className="p-2.5 rounded bg-[#F7F4EC] border border-[#E5E0D4] text-[11px] font-mono-code text-[#8A6D2B] font-bold">
              {cveLoadStatus}
            </div>
          )}

          {/* Vulnerability Description Textarea */}
          <div className="space-y-2">
            <div className="flex justify-between items-center text-xs font-mono-code">
              <label htmlFor="description" className="font-bold text-[#111111]">
                Vulnerability Advisory Description *
              </label>
              <span className="text-[#8A6D2B] text-[11px]">Disclosure-Time (t=0) Information</span>
            </div>

            <textarea
              id="description"
              rows={5}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="A vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code..."
              className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-3.5 text-xs text-[#111111] font-sans focus:outline-none focus:border-[#B89A5A]"
              required
            />
          </div>

          {/* Form Fields: Vendor, Product, Asset Context */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono-code">
            <div>
              <label className="text-[#5E5A52] block mb-1">CPE Vendor:</label>
              <input
                type="text"
                value={cpeVendor}
                onChange={(e) => setCpeVendor(e.target.value)}
                placeholder="e.g. apache"
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-2.5 text-[#111111] focus:outline-none focus:border-[#B89A5A]"
              />
            </div>

            <div>
              <label className="text-[#5E5A52] block mb-1">CPE Product:</label>
              <input
                type="text"
                value={cpeProduct}
                onChange={(e) => setCpeProduct(e.target.value)}
                placeholder="e.g. http_server"
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-2.5 text-[#111111] focus:outline-none focus:border-[#B89A5A]"
              />
            </div>

            <div>
              <label className="text-[#5E5A52] block mb-1">Target DB Asset (Optional):</label>
              <select
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-2.5 text-[#111111] focus:outline-none focus:border-[#B89A5A]"
              >
                <option value="">Ad-hoc / Manual Criticality</option>
                {assets.map((a) => (
                  <option key={a.asset_id} value={a.asset_id}>
                    {a.asset_name} ({a.environment})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-[#5E5A52] block mb-1">Fallback Asset Criticality:</label>
              <select
                value={assetCriticality}
                disabled={Boolean(selectedAssetId)}
                onChange={(e) => setAssetCriticality(parseFloat(e.target.value))}
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg p-2.5 text-[#111111] focus:outline-none focus:border-[#B89A5A] disabled:opacity-50"
              >
                <option value={0.90}>Critical (0.90)</option>
                <option value={0.75}>High (0.75)</option>
                <option value={0.50}>Medium (0.50)</option>
                <option value={0.25}>Low (0.25)</option>
              </select>
            </div>
          </div>

          {/* Explanation note */}
          <div className="p-3.5 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] text-xs font-mono-code text-[#8A6D2B]">
            Only vulnerability information available at time t=0 is used for ML severity prediction.
          </div>

          {/* Primary CTA */}
          <button
            type="submit"
            disabled={isLoading || !description.trim()}
            className="w-full py-3.5 rounded-lg bg-[#111111] hover:bg-[#282828] text-[#F7F4EC] font-mono-code font-bold text-xs uppercase tracking-wider transition-all shadow-sm flex items-center justify-center gap-2 disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4 text-[#B89A5A]" />
            <span>[ Analyze Vulnerability ]</span>
          </button>
        </form>
      </div>
      )}

      {/* Backend API Error Display */}
      {errorMsg && (
        <div className="p-5 rounded-lg bg-red-50 border border-red-200 text-xs font-mono-code space-y-3">
          <div className="flex items-center gap-2 text-[#B42318] font-bold">
            <AlertCircle className="w-4 h-4" />
            <span>Backend Analysis Failed</span>
          </div>
          <p className="text-[#5E5A52] font-sans">{errorMsg}</p>
          <button
            onClick={handleSubmit}
            className="px-4 py-2 rounded bg-[#111111] text-[#F7F4EC] text-xs font-mono-code font-bold flex items-center gap-2 hover:bg-[#282828]"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#B89A5A]" />
            <span>Retry Analysis</span>
          </button>
        </div>
      )}

      {/* Loading Progress State - 7 Pipeline Steps */}
      {isLoading && (
        <div className="card-cream p-6 space-y-4">
          <div className="flex items-center justify-between text-xs font-mono-code font-bold text-[#8A6D2B] uppercase">
            <span>Executing Decision Pipeline...</span>
            <span>{Math.round(((currentStep + 1) / 7) * 100)}%</span>
          </div>

          <div className="space-y-2 text-xs font-mono-code">
            {pipelineSteps.map((step, idx) => (
              <div
                key={idx}
                className={`p-2.5 rounded-lg border transition-all flex items-center gap-2.5 ${idx < currentStep
                  ? 'bg-emerald-50/60 border-emerald-200 text-[#18794E] font-bold'
                  : idx === currentStep
                    ? 'bg-[#F4EFE2] border-[#E5D7B5] text-[#8A6D2B] font-bold shadow-2xs'
                    : 'bg-[#F7F4EC] border-[#E5E0D4] text-[#5E5A52]'
                  }`}
              >
                <span>{idx < currentStep ? '✓' : idx === currentStep ? '→' : '•'}</span>
                <span>{step}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

