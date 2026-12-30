/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useRef, useState } from 'react';
import { AnalyzerPanel } from './components/AnalyzerPanel';
import { DisclaimerFooter } from './components/DisclaimerFooter';
import { Header } from './components/Header';
import { HowItWorksAside, RoadmapSection, RubricSection } from './components/InfoSections';
import { ResultsView } from './components/ResultsView';
import { analyzeEmail } from './engine/emailAnalyzer';
import type { AnalysisMode, AnalysisReport } from './engine/types';
import { analyzeUrl } from './engine/urlAnalyzer';

export default function App() {
  const [mode, setMode] = useState<AnalysisMode>('url');
  const [inputs, setInputs] = useState<Record<AnalysisMode, string>>({
    url: '',
    email: '',
  });
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const resultsAnchorRef = useRef<HTMLDivElement>(null);

  const currentInput = inputs[mode];

  const handleModeChange = (nextMode: AnalysisMode) => {
    setMode(nextMode);
    setValidationError(null);
    setReport(null);
  };

  const handleInputChange = (value: string) => {
    setInputs((prev) => ({ ...prev, [mode]: value }));
    if (validationError) {
      setValidationError(null);
    }
  };

  const handleAnalyze = () => {
    const trimmed = currentInput.trim();
    if (!trimmed) {
      setReport(null);
      setValidationError(
        mode === 'url'
          ? 'Please paste a URL before running an analysis.'
          : 'Please paste raw email headers and/or body text before running an analysis.',
      );
      textareaRef.current?.focus();
      return;
    }

    if (mode === 'url') {
      const result = analyzeUrl(trimmed);
      if (result.parseError) {
        setReport(null);
        setValidationError(result.parseError);
        textareaRef.current?.focus();
        return;
      }
      setValidationError(null);
      setReport(result);
    } else {
      const result = analyzeEmail(trimmed);
      setValidationError(null);
      setReport(result);
    }

    // Bring results into view smoothly on narrow screens
    requestAnimationFrame(() => {
      if (window.innerWidth < 1024 && resultsAnchorRef.current) {
        resultsAnchorRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  };

  const handleClear = () => {
    setInputs((prev) => ({ ...prev, [mode]: '' }));
    setValidationError(null);
    setReport(null);
    textareaRef.current?.focus();
  };

  const handleNewScan = () => {
    setInputs((prev) => ({ ...prev, [mode]: '' }));
    setValidationError(null);
    setReport(null);
    const analyzerEl = document.getElementById('analyzer');
    if (analyzerEl) {
      analyzerEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    requestAnimationFrame(() => {
      textareaRef.current?.focus();
    });
  };

  return (
    <div id="top" className="min-h-screen flex flex-col bg-[#F8FAFC] text-[#0F172A]">
      <Header onNewScan={handleNewScan} />

      <main className="flex-1 mx-auto w-full max-w-[1160px] px-4 sm:px-6 lg:px-8 pt-6 sm:pt-7 pb-8 space-y-10">
        {/* Intro header */}
        <div className="max-w-[70ch]">
          <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-[#0F172A] [text-wrap:balance]">
            Inspect suspicious URLs and emails offline
          </h1>
          <p className="mt-3 text-base leading-relaxed text-[#475569]">
            Paste a link or raw email to receive a transparent, explainable risk score based on
            structural patterns, header alignment, and brand-impersonation checks — without ever
            opening or transmitting the input.
          </p>
        </div>

        {/* Main workspace grid */}
        <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_320px] gap-6 items-start">
          <div className="space-y-6 min-w-0">
            <AnalyzerPanel
              mode={mode}
              input={currentInput}
              validationError={validationError}
              textareaRef={textareaRef}
              onModeChange={handleModeChange}
              onInputChange={handleInputChange}
              onAnalyze={handleAnalyze}
              onClear={handleClear}
            />

            <div ref={resultsAnchorRef} className="scroll-mt-24">
              {report ? (
                <ResultsView report={report} />
              ) : (
                <div className="border border-dashed border-[#CBD5E1] rounded-lg px-5 sm:px-6 py-8 text-center bg-[#FFFFFF]/60">
                  <h2 className="text-sm font-semibold text-[#0F172A]">
                    No scan results yet
                  </h2>
                  <p className="mt-1.5 text-sm text-[#64748B] max-w-[52ch] mx-auto">
                    {mode === 'url'
                      ? 'Paste a URL above and click Analyze to inspect its structure, domain anatomy, and brand-lookalike signals.'
                      : 'Paste raw email headers and body text above, then click Analyze to check sender alignment, urgency cues, attachments, and embedded links.'}
                  </p>
                </div>
              )}
            </div>
          </div>

          <div className="lg:sticky lg:top-24">
            <HowItWorksAside />
          </div>
        </div>

        <RubricSection />
        <RoadmapSection />
      </main>

      <DisclaimerFooter />
    </div>
  );
}
