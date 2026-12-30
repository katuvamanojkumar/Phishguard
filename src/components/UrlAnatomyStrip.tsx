import type { UrlAnatomy } from '../engine/types';

interface UrlAnatomyStripProps {
  anatomy: UrlAnatomy;
}

export function UrlAnatomyStrip({ anatomy }: UrlAnatomyStripProps) {
  const segments: { label: string; value: string; note?: string; highlight?: 'warn' | 'focus' }[] = [
    {
      label: 'Scheme',
      value: anatomy.scheme ? `${anatomy.scheme}://` : 'Not specified',
      highlight: anatomy.scheme === 'http' ? 'warn' : undefined,
      note: anatomy.scheme === 'http' ? 'Unencrypted' : undefined,
    },
  ];

  if (anatomy.userinfo) {
    segments.push({
      label: 'Before "@"',
      value: `${anatomy.userinfo}@`,
      highlight: 'warn',
      note: 'Ignored as host',
    });
  }

  if (anatomy.subdomains.length > 0) {
    segments.push({
      label: anatomy.subdomains.length === 1 ? 'Subdomain' : `Subdomains (${anatomy.subdomains.length})`,
      value: anatomy.subdomains.join('.'),
      highlight: anatomy.subdomains.length > 3 ? 'warn' : undefined,
      note: anatomy.subdomains.length > 3 ? 'Deep nesting' : undefined,
    });
  }

  segments.push({
    label: anatomy.isIpHost ? 'IP Host' : 'Registrable domain',
    value: anatomy.registrableDomain,
    highlight: anatomy.isIpHost || anatomy.isPunycode ? 'warn' : 'focus',
    note: anatomy.isIpHost ? 'Raw IP' : anatomy.isPunycode ? 'Punycode / IDN' : 'True owner host',
  });

  if (anatomy.port) {
    const standard =
      (anatomy.scheme === 'http' && anatomy.port === '80') ||
      (anatomy.scheme === 'https' && anatomy.port === '443');
    segments.push({
      label: 'Port',
      value: `:${anatomy.port}`,
      highlight: standard ? undefined : 'warn',
      note: standard ? 'Standard' : 'Non-standard',
    });
  }

  if (anatomy.path && anatomy.path !== '/') {
    segments.push({
      label: 'Path',
      value: anatomy.path,
    });
  }

  if (anatomy.query) {
    segments.push({
      label: 'Query',
      value: anatomy.query,
    });
  }

  return (
    <div className="py-5 border-b border-[#E2E8F0]">
      <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
        <h3 className="text-sm font-semibold text-[#0F172A]">URL Anatomy Breakdown</h3>
        <span className="text-xs text-[#64748B] font-mono-tabular">
          {anatomy.length} characters · Plain text only (non-clickable)
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-4">
        {segments.map((seg) => (
          <div key={seg.label} className="min-w-0">
            <p className="text-xs text-[#64748B]">
              {seg.label}
              {seg.note && (
                <>
                  <span aria-hidden="true" className="mx-1.5">
                    ·
                  </span>
                  <span className={seg.highlight === 'warn' ? 'text-[#B91C1C] font-medium' : 'text-[#475569]'}>
                    {seg.note}
                  </span>
                </>
              )}
            </p>
            <p
              className={`mt-1 font-mono text-sm break-all ${
                seg.highlight === 'warn'
                  ? 'text-[#B91C1C] font-semibold'
                  : seg.highlight === 'focus'
                    ? 'text-[#1E3A8A] font-semibold'
                    : 'text-[#0F172A]'
              }`}
            >
              {seg.value}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
