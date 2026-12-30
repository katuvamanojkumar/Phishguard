import { useRef, type RefObject } from 'react';
import { Globe, Mail, RotateCcw, Search } from 'lucide-react';
import type { AnalysisMode } from '../engine/types';

interface AnalyzerPanelProps {
  mode: AnalysisMode;
  input: string;
  validationError: string | null;
  textareaRef: RefObject<HTMLTextAreaElement | null>;
  onModeChange: (mode: AnalysisMode) => void;
  onInputChange: (value: string) => void;
  onAnalyze: () => void;
  onClear: () => void;
}

export function AnalyzerPanel({
  mode,
  input,
  validationError,
  textareaRef,
  onModeChange,
  onInputChange,
  onAnalyze,
  onClear,
}: AnalyzerPanelProps) {
  const urlTabRef = useRef<HTMLButtonElement>(null);
  const emailTabRef = useRef<HTMLButtonElement>(null);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      onAnalyze();
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, targetMode: AnalysisMode) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next: AnalysisMode = targetMode === 'url' ? 'email' : 'url';
      onModeChange(next);
      (next === 'url' ? urlTabRef.current : emailTabRef.current)?.focus();
    }
  };

  const isUrlMode = mode === 'url';

  return (
    <section
      id="analyzer"
      aria-label="Phishing analyzer input"
      className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg p-5 sm:p-6"
    >
      {/* Mode toggle */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-5 border-b border-[#E2E8F0]">
        <div
          role="tablist"
          aria-label="Analysis mode"
          className="inline-flex items-center p-1 bg-[#F1F5F9] rounded-md self-start"
        >
          <button
            ref={urlTabRef}
            id="tab-url"
            type="button"
            role="tab"
            aria-selected={isUrlMode}
            aria-controls="panel-analyzer-input"
            onClick={() => onModeChange('url')}
            onKeyDown={(e) => handleTabKeyDown(e, 'url')}
            className={`inline-flex items-center gap-2 min-h-[40px] px-4 py-2 text-sm font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
              isUrlMode
                ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            <Globe className="w-4 h-4 shrink-0" aria-hidden="true" />
            Analyze URL
          </button>
          <button
            ref={emailTabRef}
            id="tab-email"
            type="button"
            role="tab"
            aria-selected={!isUrlMode}
            aria-controls="panel-analyzer-input"
            onClick={() => onModeChange('email')}
            onKeyDown={(e) => handleTabKeyDown(e, 'email')}
            className={`inline-flex items-center gap-2 min-h-[40px] px-4 py-2 text-sm font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
              !isUrlMode
                ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            <Mail className="w-4 h-4 shrink-0" aria-hidden="true" />
            Analyze Email
          </button>
        </div>

        <p className="text-xs text-[#64748B] whitespace-nowrap">
          {isUrlMode ? 'Pattern & brand inspection' : 'Headers, body & link inspection'}
        </p>
      </div>

      {/* Input panel */}
      <div
        id="panel-analyzer-input"
        role="tabpanel"
        aria-labelledby={isUrlMode ? 'tab-url' : 'tab-email'}
        className="pt-5"
      >
        <div className="flex items-baseline justify-between gap-4 mb-2">
          <label
            htmlFor="phishguard-input"
            className="text-sm font-medium text-[#0F172A]"
          >
            {isUrlMode
              ? 'Paste a URL to inspect'
              : 'Paste raw email content (headers + body)'}
          </label>
          <span className="text-xs text-[#64748B] tabular-nums">
            {input.length} {input.length === 1 ? 'char' : 'chars'}
          </span>
        </div>

        <textarea
          ref={textareaRef}
          id="phishguard-input"
          name="phishguard-input"
          value={input}
          onChange={(e) => onInputChange(e.target.value)}
          onKeyDown={handleKeyDown}
          rows={isUrlMode ? 4 : 9}
          spellCheck={false}
          autoCapitalize="none"
          autoCorrect="off"
          placeholder={
            isUrlMode
              ? 'https://example.com/path/to/inspect'
              : 'From: Sender Name <sender@domain.com>\nReply-To: reply@domain.com\nTo: recipient@domain.com\nSubject: Message subject\n\nPaste the message body here...'
          }
          aria-describedby={validationError ? 'input-error-msg' : 'input-helper-msg'}
          aria-invalid={Boolean(validationError)}
          className={`w-full rounded-md border bg-[#F8FAFC] px-3.5 py-3 font-mono text-sm leading-relaxed text-[#0F172A] placeholder:text-[#94A3B8] resize-y transition-colors focus:bg-[#FFFFFF] focus-visible:outline-none focus-visible:ring-2 ${
            validationError
              ? 'border-[#DC2626] focus-visible:ring-[#DC2626]'
              : 'border-[#CBD5E1] focus-visible:ring-[#1D4ED8] focus:border-[#1D4ED8]'
          }`}
        />

        {validationError ? (
          <p
            id="input-error-msg"
            role="alert"
            className="mt-2 text-sm text-[#B91C1C]"
          >
            {validationError}
          </p>
        ) : (
          <p id="input-helper-msg" className="mt-2 text-xs text-[#64748B]">
            {isUrlMode
              ? 'Text-only check — submitted links are never fetched, resolved, or made clickable.'
              : 'Include full headers (From, Reply-To, Return-Path, To) when available. All pasted content is analyzed strictly as untrusted data.'}
          </p>
        )}

        {/* Action row */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onAnalyze}
              className="inline-flex items-center justify-center gap-2 min-h-[44px] px-6 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] active:bg-[#1E3A8A] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
            >
              <Search className="w-4 h-4 shrink-0" aria-hidden="true" />
              Analyze
            </button>

            <button
              type="button"
              onClick={onClear}
              disabled={!input && !validationError}
              className="inline-flex items-center justify-center gap-2 min-h-[44px] px-5 py-2.5 text-sm font-medium text-[#334155] bg-[#FFFFFF] border border-[#CBD5E1] hover:bg-[#F8FAFC] hover:text-[#0F172A] disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-2"
            >
              <RotateCcw className="w-4 h-4 shrink-0" aria-hidden="true" />
              Clear
            </button>
          </div>

          <p className="text-xs text-[#64748B] hidden sm:block">
            Shortcut: Ctrl / Cmd + Enter
          </p>
        </div>
      </div>
    </section>
  );
}
