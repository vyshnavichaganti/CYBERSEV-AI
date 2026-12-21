import { SeverityClass, RiskBand, SsvcAction } from '@/types/api';

export function getSeverityBadgeBg(sev: SeverityClass | string): string {
  const upper = String(sev).toUpperCase();
  switch (upper) {
    case 'LOW':
      return 'bg-emerald-50 text-[#18794E] border border-emerald-200 font-bold';
    case 'MEDIUM':
      return 'bg-amber-50 text-[#B7791F] border border-amber-200 font-bold';
    case 'HIGH':
      return 'bg-orange-50 text-orange-800 border border-orange-200 font-bold';
    case 'CRITICAL':
      return 'bg-red-50 text-[#B42318] border border-red-200 font-extrabold shadow-xs';
    default:
      return 'bg-stone-100 text-stone-700 border border-stone-200 font-medium';
  }
}

export function getSeverityTextColor(sev: SeverityClass | string): string {
  const upper = String(sev).toUpperCase();
  switch (upper) {
    case 'LOW':
      return 'text-[#18794E]';
    case 'MEDIUM':
      return 'text-[#B7791F]';
    case 'HIGH':
      return 'text-orange-700';
    case 'CRITICAL':
      return 'text-[#B42318]';
    default:
      return 'text-stone-600';
  }
}

export function getRiskBandColor(band: RiskBand | string): string {
  const upper = String(band).toUpperCase();
  switch (upper) {
    case 'LOW':
      return 'text-[#18794E] border-emerald-200 bg-emerald-50';
    case 'MODERATE':
      return 'text-[#B7791F] border-amber-200 bg-amber-50';
    case 'HIGH':
      return 'text-orange-800 border-orange-200 bg-orange-50';
    case 'CRITICAL':
      return 'text-[#B42318] border-red-200 bg-red-50 font-bold';
    default:
      return 'text-stone-700 border-stone-200 bg-stone-50';
  }
}

export function getSsvcPriorityColor(action: SsvcAction | string): string {
  const upper = String(action).toUpperCase();
  switch (upper) {
    case 'ACT':
      return 'bg-[#B42318] text-white border border-red-700 font-extrabold shadow-sm';
    case 'ATTEND':
      return 'bg-[#B7791F] text-white border border-amber-700 font-bold';
    case 'TRACK*':
      return 'bg-[#B89A5A] text-[#111111] border border-[#9E8038] font-bold';
    case 'TRACK':
      return 'bg-[#18794E] text-white border border-emerald-700 font-medium';
    default:
      return 'bg-stone-800 text-stone-100 border border-stone-700';
  }
}

export function getRecommendedActionText(action: SsvcAction | string, _severity: string, _epss: number | null | undefined, _isKev: boolean): string {
  void _severity;
  void _epss;
  void _isKev;
  const upper = String(action).toUpperCase();
  if (upper === 'ACT') {
    return 'Prioritize immediate remediation. Validate affected internal systems and deploy vendor updates out-of-band.';
  } else if (upper === 'ATTEND') {
    return 'Schedule remediation within the upcoming standard patching cycle. Validate mitigating controls and monitor exposure.';
  } else if (upper === 'TRACK*') {
    return 'Monitor threat intelligence feeds. Re-evaluate priority if active exploitation is detected or asset criticality changes.';
  } else {
    return 'Routine tracking under standard security maintenance procedures. No immediate emergency action required.';
  }
}

export function formatDate(timestamp: number | string): string {
  const d = typeof timestamp === 'number' ? new Date(timestamp * 1000) : new Date(timestamp);
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}
