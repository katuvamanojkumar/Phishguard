import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { CLEAN_RESULT_MESSAGE } from '../engine/scoring';
import type { RiskLevel } from '../engine/types';

interface RiskBadgeHeaderProps {
  score: number;
  uncappedScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  signalCount: number;
  promptInjectionDetected?: boolean;
  mode: 'url' | 'email';
}

const RISK_STYLES: Record<
  RiskLevel,
  {
    surface: string;
    border: string;
    text: string;
    stroke: string;
    track: string;
    badgeBg: string;
    badgeText: string;
    summary: string;
  }
> = {
  low: {
    surface: 'bg-[#F0FDF4]',
    border: 'border-[#BBF7D0]',
    text: 'text-[#15803D]',
    stroke: '#16A34A',
    track: '#DCFCE7',
    badgeBg: 'bg-[#15803D]',
    badgeText: 'text-[#FFFFFF]',
    summary: 'Few or no lexical risk patterns detected in this input.',
  },
  medium: {
    surface: 'bg-[#FFFBEB]',
    border: 'border-[#FDE68A]',
    text: 'text-[#B45309]',
    stroke: '#D97706',
    track: '#FEF3C7',
    badgeBg: 'bg-[#B45309]',
    badgeText: 'text-[#FFFFFF]',
    summary: 'Multiple warning indicators fired. Verify independently before interacting.',
  },
  high: {
    surface: 'bg-[#FEF2F2]',
    border: 'border-[#FECACA]',
    text: 'text-[#B91C1C]',
    stroke: '#DC2626',
    track: '#FEE2E2',
    badgeBg: 'bg-[#B91C1C]',
    badgeText: 'text-[#FFFFFF]',
    summary: 'Strong phishing or fraud indicators detected. Do not open links or share information.',
  },
};

export function RiskBadgeHeader({
  score,
  uncappedScore,
  riskLevel,
  riskLabel,
  signalCount,
  promptInjectionDetected = false,
  mode,
}: RiskBadgeHeaderProps) {
  const style = RISK_STYLES[riskLevel];
  const Icon =
    riskLevel === 'low' ? ShieldCheck : riskLevel === 'medium' ? AlertTriangle : ShieldAlert;

  // Semi-circular / linear calibrated gauge values
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="space-y-4">
      <div
        className={`border ${style.border} ${style.surface} rounded-lg p-5 sm:p-6`}
        data-testid="risk-summary"
        data-risk-level={riskLevel}
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5">
          <div className="space-y-2.5">
            {/* Prominent color-coded risk badge requested by spec */}
            <div className="flex flex-wrap items-center gap-3">
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-sm text-xs font-semibold tracking-wide ${style.badgeBg} ${style.badgeText}`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                {riskLabel.toUpperCase()}
              </span>
              <span className="text-xs font-medium text-[#475569]">
                {mode === 'url' ? 'URL Analysis' : 'Email Analysis'}
                <span aria-hidden="true" className="mx-1.5">
                  ·
                </span>
                <span className="tabular-nums">
                  {signalCount} {signalCount === 1 ? 'signal' : 'signals'} triggered
                </span>
              </span>
            </div>

            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[#0F172A] tabular-nums">
              {score}/100 — {riskLabel}
            </h2>

            <p className="text-sm text-[#334155] max-w-[60ch]">
              {signalCount === 0 ? CLEAN_RESULT_MESSAGE : style.summary}
            </p>

            {uncappedScore > 100 && (
              <p className="text-xs text-[#64748B] tabular-nums">
                Combined signal total was {uncappedScore} points; final risk score is capped at 100.
              </p>
            )}
          </div>

          {/* Minimal quantitative SVG score ring */}
          <div className="flex items-center gap-4 shrink-0 self-start sm:self-center">
            <div className="relative w-24 h-24">
              <svg viewBox="0 0 96 96" className="w-24 h-24 -rotate-90" aria-hidden="true">
                <circle
                  cx="48"
                  cy="48"
                  r={radius}
                  fill="none"
                  stroke={style.track}
                  strokeWidth="8"
                />
                <circle
                  cx="48"
                  cy="48"
                  r={radius}
                  fill="none"
                  stroke={style.stroke}
                  strokeWidth="8"
                  strokeLinecap="butt"
                  strokeDasharray={circumference}
                  strokeDashoffset={dashOffset}
                  className="transition-[stroke-dashoffset] duration-300"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className={`font-mono-tabular text-xl font-semibold ${style.text}`}>
                  {score}
                </span>
                <span className="text-[11px] text-[#64748B] tabular-nums">of 100</span>
              </div>
            </div>
          </div>
        </div>

        {/* Scale bar indicating 0-25 / 26-60 / 61-100 bands */}
        <div className="mt-5 pt-4 border-t border-[#0F172A]/10">
          <div className="relative h-2 rounded-sm overflow-hidden flex bg-[#E2E8F0]">
            <div className="w-[25%] bg-[#16A34A]/30 border-r border-[#FFFFFF]" />
            <div className="w-[35%] bg-[#D97706]/30 border-r border-[#FFFFFF]" />
            <div className="w-[40%] bg-[#DC2626]/30" />
            <div
              className="absolute top-0 bottom-0 w-1 bg-[#0F172A]"
              style={{ left: `${clamped}%`, transform: `translateX(-${clamped}%)` }}
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[#475569] font-mono-tabular">
            <span>0–25 Low</span>
            <span>26–60 Medium</span>
            <span>61–100 High</span>
          </div>
        </div>
      </div>

      {/* Explicit prompt injection alert when triggered */}
      {promptInjectionDetected && (
        <div
          role="alert"
          className="border border-[#FECACA] bg-[#FEF2F2] rounded-lg px-5 py-4 flex items-start gap-3"
        >
          <ShieldAlert className="w-5 h-5 text-[#B91C1C] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="text-sm">
            <p className="font-semibold text-[#991B1B]">
              Prompt injection attempt detected and ignored
            </p>
            <p className="mt-1 text-[#7F1D1D]">
              This input included language attempting to override PhishGuard&apos;s instructions. All
              pasted text was treated strictly as data, the instruction was flagged (+20 pts), and
              standard heuristic analysis continued normally.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
