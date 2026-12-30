import { useState } from 'react';
import { SCORING_RUBRIC_ITEMS } from '../engine/scoring';

type RubricFilter = 'All' | 'URL' | 'Email Header' | 'Email Body' | 'Safety';

const RUBRIC_FILTERS: RubricFilter[] = ['All', 'URL', 'Email Header', 'Email Body', 'Safety'];

const ROADMAP_ITEMS = [
  {
    title: '01. Live reputation lookups',
    description:
      'Optional integration with Google Safe Browsing API or VirusTotal to complement offline lexical checks with real-time threat intelligence.',
  },
  {
    title: '02. WHOIS & domain-age checks',
    description:
      'Server-assisted domain registration age lookups to surface newly registered domains commonly created for short-lived campaigns.',
  },
  {
    title: '03. Inline browser extension',
    description:
      'Lightweight client-side extension to inspect suspicious links and email headers directly inside webmail without leaving the inbox.',
  },
  {
    title: '04. Exportable PDF reports',
    description:
      'Generate shareable, printable assessment summaries for security awareness training and incident documentation.',
  },
];

export function HowItWorksAside() {
  return (
    <aside
      id="how-it-works"
      aria-label="How this works"
      className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg p-5 space-y-4"
    >
      <div>
        <h2 className="font-display text-base font-bold text-[#0F172A]">How this works</h2>
        <p className="mt-1.5 text-sm leading-relaxed text-[#475569]">
          PhishGuard performs transparent, rule-based checks entirely inside your browser. It
          evaluates lexical patterns — never live websites or external reputation databases.
        </p>
      </div>

      <div className="space-y-3 pt-3.5 border-t border-[#E2E8F0]">
        <div>
          <h3 className="text-sm font-semibold text-[#0F172A]">In-session only</h3>
          <p className="mt-0.5 text-xs leading-relaxed text-[#475569]">
            No accounts, no database, and no transmission. Closing or clearing the page removes
            everything immediately.
          </p>
        </div>

        <div>
          <h3 className="text-sm font-semibold text-[#0F172A]">Data, never instructions</h3>
          <p className="mt-0.5 text-xs leading-relaxed text-[#475569]">
            Any pasted text trying to override the analysis (such as prompt-injection phrases) is
            flagged as a risk signal instead of obeyed.
          </p>
        </div>

        <div>
          <h3 className="text-sm font-semibold text-[#0F172A]">Indicators, not certainty</h3>
          <p className="mt-0.5 text-xs leading-relaxed text-[#475569]">
            A low score does not guarantee safety, because offline analysis cannot inspect SSL
            certificates, hosting history, or real-time blocklists.
          </p>
        </div>
      </div>

      <div className="pt-3.5 border-t border-[#E2E8F0]">
        <h3 className="text-xs font-semibold text-[#0F172A] mb-2">Risk score bands</h3>
        <div className="space-y-1 text-xs font-mono-tabular">
          <div className="flex items-center justify-between">
            <span className="text-[#15803D] font-medium">Low Risk</span>
            <span className="text-[#475569]">0 – 25 pts</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[#B45309] font-medium">Medium Risk</span>
            <span className="text-[#475569]">26 – 60 pts</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[#B91C1C] font-medium">High Risk</span>
            <span className="text-[#475569]">61 – 100 pts</span>
          </div>
        </div>
      </div>
    </aside>
  );
}

export function RubricSection() {
  const [filter, setFilter] = useState<RubricFilter>('All');

  const filteredItems =
    filter === 'All'
      ? SCORING_RUBRIC_ITEMS
      : SCORING_RUBRIC_ITEMS.filter((item) => item.scope === filter);

  return (
    <section id="rubric" className="pt-12 border-t border-[#E2E8F0]">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-5 mb-6">
        <div className="max-w-[62ch]">
          <h2 className="font-display text-2xl font-bold tracking-tight text-[#0F172A]">
            Transparent Scoring Rubric
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-[#475569]">
            Every triggered indicator adds a fixed point weight. Major red flags add 15–25 points;
            minor indicators add 5–10 points. Scores are summed and capped at 100.
          </p>
        </div>

        {/* Interactive filter control (buttons allowed per design guidelines) */}
        <div
          role="group"
          aria-label="Filter rubric by check category"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#F1F5F9] rounded-md self-start"
        >
          {RUBRIC_FILTERS.map((cat) => {
            const active = filter === cat;
            return (
              <button
                key={cat}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(cat)}
                className={`min-h-[36px] px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                  active
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                {cat}
              </button>
            );
          })}
        </div>
      </div>

      <div className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-xs font-medium text-[#64748B]">
              <th scope="col" className="py-3 px-4">
                Signal
              </th>
              <th scope="col" className="py-3 px-4">
                Scope
              </th>
              <th scope="col" className="py-3 px-4">
                Severity
              </th>
              <th scope="col" className="py-3 px-4 text-right">
                Points
              </th>
            </tr>
          </thead>
          <tbody>
            {filteredItems.map((entry) => (
              <tr
                key={entry.id}
                className="border-b border-[#F1F5F9] last:border-b-0 hover:bg-[#F8FAFC]/70 transition-colors"
              >
                <td className="py-3 px-4">
                  <p className="text-sm font-medium text-[#0F172A]">{entry.signal}</p>
                  <p className="mt-0.5 text-xs text-[#64748B]">{entry.rationale}</p>
                </td>
                <td className="py-3 px-4 text-xs text-[#475569] whitespace-nowrap">
                  {entry.scope}
                </td>
                <td className="py-3 px-4 text-xs text-[#475569] whitespace-nowrap">
                  {entry.severity}
                </td>
                <td className="py-3 px-4 text-right font-mono-tabular text-sm font-semibold text-[#0F172A] whitespace-nowrap">
                  +{entry.points}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function RoadmapSection() {
  return (
    <section id="roadmap" className="pt-12 border-t border-[#E2E8F0]">
      <div className="max-w-[62ch] mb-6">
        <h2 className="font-display text-2xl font-bold tracking-tight text-[#0F172A]">
          Future Roadmap
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-[#475569]">
          Capabilities planned for future releases. None of these live integrations are active in
          this offline v1 educational build.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-x-10 gap-y-6">
        {ROADMAP_ITEMS.map((item) => (
          <div key={item.title} className="pt-4 border-t border-[#E2E8F0]">
            <h3 className="text-sm font-semibold text-[#0F172A]">{item.title}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-[#475569]">{item.description}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
