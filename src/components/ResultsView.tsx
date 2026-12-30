import { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  HelpCircle,
  Info,
} from 'lucide-react';
import { CLEAN_RESULT_MESSAGE } from '../engine/scoring';
import type { AnalysisReport, CheckFinding, UrlAnalysisResult } from '../engine/types';
import { RiskBadgeHeader } from './RiskBadgeHeader';
import { UrlAnatomyStrip } from './UrlAnatomyStrip';

interface ResultsViewProps {
  report: AnalysisReport;
}

function FindingRow({ finding }: { finding: CheckFinding }) {
  const isDetected = finding.status === 'detected';
  const isInconclusive = finding.status === 'inconclusive';

  return (
    <tr className="border-b border-[#F1F5F9] last:border-b-0 align-top">
      <td className="py-3 pr-4 text-sm font-medium text-[#0F172A] min-w-[200px]">
        <div>{finding.label}</div>
        <div className="mt-0.5 text-xs font-normal text-[#64748B] whitespace-nowrap">
          {finding.category}
          {finding.severity !== 'info' && (
            <>
              <span aria-hidden="true" className="mx-1.5">
                ·
              </span>
              <span>{finding.severity === 'major' ? 'Major check' : 'Minor check'}</span>
            </>
          )}
        </div>
      </td>
      <td className="py-3 px-4 whitespace-nowrap text-xs font-medium">
        {isDetected ? (
          <span className="inline-flex items-center gap-1.5 text-[#B91C1C]">
            <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            Detected
          </span>
        ) : isInconclusive ? (
          <span className="inline-flex items-center gap-1.5 text-[#B45309]">
            <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            Inconclusive
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-[#15803D]">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            Clear
          </span>
        )}
      </td>
      <td className="py-3 px-4 text-right font-mono-tabular text-xs whitespace-nowrap">
        {isDetected && finding.points > 0 ? (
          <span className="font-semibold text-[#B91C1C]">+{finding.points}</span>
        ) : (
          <span className="text-[#94A3B8]">0</span>
        )}
      </td>
      <td className="py-3 pl-4 text-xs leading-relaxed text-[#475569] min-w-[220px]">
        <p>{finding.explanation}</p>
        {finding.evidence && finding.evidence.length > 0 && (
          <div className="mt-1.5 font-mono text-[11px] text-[#334155] space-y-0.5 break-all">
            {finding.evidence.map((item, idx) => (
              <div key={idx}>{item}</div>
            ))}
          </div>
        )}
      </td>
    </tr>
  );
}

function EmbeddedUrlRow({ urlReport }: { urlReport: UrlAnalysisResult }) {
  const [expanded, setExpanded] = useState(false);
  const riskColor =
    urlReport.riskLevel === 'high'
      ? 'text-[#B91C1C]'
      : urlReport.riskLevel === 'medium'
        ? 'text-[#B45309]'
        : 'text-[#15803D]';

  return (
    <div className="py-3 border-b border-[#F1F5F9] last:border-b-0">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <span className="font-mono text-xs text-[#0F172A] break-all">{urlReport.input}</span>
        <div className="flex items-center gap-4 shrink-0">
          <span className={`font-mono-tabular text-xs font-semibold ${riskColor}`}>
            {urlReport.score}/100 · {urlReport.riskLabel}
          </span>
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
            className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] underline underline-offset-2 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded-sm"
          >
            {expanded ? 'Hide details' : 'Inspect link'}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="mt-2.5 pl-3 border-l border-[#CBD5E1] text-xs text-[#475569] space-y-1">
          {urlReport.triggeredSignals.length === 0 ? (
            <p>No structural or brand-impersonation signals fired for this link.</p>
          ) : (
            urlReport.triggeredSignals.map((sig) => (
              <div key={sig.id} className="flex items-baseline justify-between gap-3">
                <span>
                  <span className="font-medium text-[#0F172A]">{sig.label}</span>
                  <span aria-hidden="true" className="mx-1.5 text-[#94A3B8]">
                    —
                  </span>
                  {sig.explanation}
                </span>
                <span className="font-mono-tabular font-semibold text-[#B91C1C] shrink-0">
                  +{sig.points}
                </span>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

export function ResultsView({ report }: ResultsViewProps) {
  const [detailsOpen, setDetailsOpen] = useState(false);

  const sortedSignals = [...report.triggeredSignals].sort((a, b) => b.points - a.points);

  return (
    <section
      aria-label="Analysis results"
      className="space-y-6"
    >
      <RiskBadgeHeader
        score={report.score}
        uncappedScore={report.uncappedScore}
        riskLevel={report.riskLevel}
        riskLabel={report.riskLabel}
        signalCount={report.triggeredSignals.length}
        promptInjectionDetected={report.mode === 'email' ? report.promptInjectionDetected : false}
        mode={report.mode}
      />

      <div className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-5 sm:px-6 divide-y divide-[#E2E8F0]">
        {/* Signals fired breakdown */}
        <div className="py-5">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
            <h3 className="text-base font-semibold text-[#0F172A]">Risk Score Breakdown</h3>
            <span className="font-mono-tabular text-xs text-[#64748B]">
              Total: {report.score}/100
              {report.uncappedScore > 100 && ` (raw ${report.uncappedScore})`}
            </span>
          </div>

          {sortedSignals.length === 0 ? (
            <p className="text-sm text-[#334155]">{CLEAN_RESULT_MESSAGE}</p>
          ) : (
            <ul className="space-y-2.5">
              {sortedSignals.map((sig) => (
                <li
                  key={sig.id}
                  className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1 sm:gap-4 text-sm"
                >
                  <div className="min-w-0">
                    <span className="font-medium text-[#0F172A]">{sig.label}</span>
                    <span className="text-[#64748B]">
                      <span aria-hidden="true" className="mx-1.5">
                        ·
                      </span>
                      {sig.category}
                    </span>
                    <p className="mt-0.5 text-xs text-[#475569] leading-relaxed">
                      {sig.explanation}
                    </p>
                  </div>
                  <span className="font-mono-tabular text-sm font-semibold text-[#B91C1C] shrink-0">
                    +{sig.points} pts
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Mode 1: URL Anatomy */}
        {report.mode === 'url' && report.anatomy && (
          <UrlAnatomyStrip anatomy={report.anatomy} />
        )}

        {/* Mode 2: Parsed Header Summary */}
        {report.mode === 'email' && (
          <div className="py-5">
            <h3 className="text-sm font-semibold text-[#0F172A] mb-3">Parsed Email Headers</h3>
            {!report.headers.hasHeaders ? (
              <p className="text-sm text-[#475569]">
                No RFC-style email headers were detected in your paste. Header-level checks are
                marked inconclusive below.
              </p>
            ) : (
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 text-sm">
                <div className="min-w-0">
                  <dt className="text-xs text-[#64748B]">From</dt>
                  <dd className="mt-0.5 font-mono text-xs text-[#0F172A] break-all">
                    {report.headers.fromRaw || 'Not present'}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-xs text-[#64748B]">Reply-To</dt>
                  <dd className="mt-0.5 font-mono text-xs text-[#0F172A] break-all">
                    {report.headers.replyToRaw || 'Not present'}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-xs text-[#64748B]">Return-Path</dt>
                  <dd className="mt-0.5 font-mono text-xs text-[#0F172A] break-all">
                    {report.headers.returnPathRaw || 'Not present'}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-xs text-[#64748B]">To</dt>
                  <dd className="mt-0.5 font-mono text-xs text-[#0F172A] break-all">
                    {report.headers.toRaw || 'Missing'}
                  </dd>
                </div>
                {report.headers.subject && (
                  <div className="sm:col-span-2 min-w-0">
                    <dt className="text-xs text-[#64748B]">Subject</dt>
                    <dd className="mt-0.5 text-sm text-[#0F172A] break-words">
                      {report.headers.subject}
                    </dd>
                  </div>
                )}
              </dl>
            )}
          </div>
        )}

        {/* Mode 2: Embedded URLs */}
        {report.mode === 'email' && (
          <div className="py-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2 mb-2">
              <h3 className="text-sm font-semibold text-[#0F172A]">
                Embedded Links Analyzed ({report.embeddedUrls.length})
              </h3>
              <span className="text-xs text-[#64748B]">
                Rendered as non-clickable text · Evaluated via URL heuristics
              </span>
            </div>

            {report.embeddedUrls.length === 0 ? (
              <p className="text-sm text-[#475569]">
                No embedded web URLs were detected in the message body.
              </p>
            ) : (
              <div>
                {report.embeddedUrls.map((urlReport, idx) => (
                  <EmbeddedUrlRow key={`${urlReport.input}-${idx}`} urlReport={urlReport} />
                ))}
              </div>
            )}
          </div>
        )}

        {/* Transparency Note (exact required text) */}
        <div className="py-4 flex items-start gap-2.5 text-xs leading-relaxed text-[#475569]">
          <Info className="w-4 h-4 text-[#64748B] shrink-0 mt-0.5" aria-hidden="true" />
          <p>{report.transparencyNote}</p>
        </div>

        {/* Collapsible Detailed Findings */}
        <div className="py-4">
          <button
            type="button"
            id="toggle-detailed-findings"
            onClick={() => setDetailsOpen((prev) => !prev)}
            aria-expanded={detailsOpen}
            aria-controls="detailed-findings-panel"
            className="w-full flex items-center justify-between gap-4 py-2 text-left cursor-pointer group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded-sm"
          >
            <div>
              <span className="text-base font-semibold text-[#0F172A] group-hover:text-[#1D4ED8] transition-colors">
                Detailed Findings
              </span>{' '}
              <span className="ml-1.5 text-xs text-[#64748B] tabular-nums">
                · {report.findings.length} checks performed
              </span>
            </div>
            {detailsOpen ? (
              <ChevronUp className="w-5 h-5 text-[#475569] shrink-0" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-5 h-5 text-[#475569] shrink-0" aria-hidden="true" />
            )}
          </button>

          {detailsOpen && (
            <div id="detailed-findings-panel" className="mt-4 overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-xs font-medium text-[#64748B]">
                    <th scope="col" className="py-2 pr-4">
                      Check
                    </th>
                    <th scope="col" className="py-2 px-4">
                      Result
                    </th>
                    <th scope="col" className="py-2 px-4 text-right">
                      Points
                    </th>
                    <th scope="col" className="py-2 pl-4">
                      Explanation
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {report.findings.map((finding) => (
                    <FindingRow key={finding.id} finding={finding} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
