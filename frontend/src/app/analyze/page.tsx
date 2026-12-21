'use client';

import { useState } from 'react';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import AnalysisForm from '@/components/analyze/AnalysisForm';
import DecisionResult from '@/components/analyze/DecisionResult';
import { AnalyzeResponse } from '@/types/api';

export default function AnalyzePage() {
  const [analysisResult, setAnalysisResult] = useState<AnalyzeResponse | null>(null);

  return (
    <Shell>
      <div className="space-y-6 max-w-7xl mx-auto">
        <SectionTabs group="analysis" />
        {analysisResult ? (
          <DecisionResult data={analysisResult} onReset={() => setAnalysisResult(null)} />
        ) : (
          <AnalysisForm onAnalysisComplete={(res) => setAnalysisResult(res)} />
        )}
      </div>
    </Shell>
  );
}
