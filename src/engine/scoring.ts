import type { CheckFinding, RiskLevel, RubricEntry } from './types';

export const OFFLINE_TRANSPARENCY_NOTE =
  'SSL certificate validity, domain registration age, and real-time blocklist status cannot be verified in this offline analysis. This assessment is based on structural and lexical patterns only.';

export const URL_SHORTENER_WARNING_NOTE =
  '⚠️ This URL uses a link shortener, which hides the real destination. A low score here reflects limited visible red flags — not confirmed safety. Verify the destination independently before clicking.';

export const CLEAN_RESULT_MESSAGE =
  'No major red flags detected — but always verify sender identity through official channels.';

export function computeRiskScore(findings: CheckFinding[]): {
  score: number;
  uncappedScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
} {
  const uncappedScore = findings
    .filter((f) => f.status === 'detected' && f.points > 0)
    .reduce((sum, f) => sum + f.points, 0);

  const score = Math.min(100, uncappedScore);

  if (score <= 25) {
    return { score, uncappedScore, riskLevel: 'low', riskLabel: 'Low Risk' };
  }
  if (score <= 60) {
    return { score, uncappedScore, riskLevel: 'medium', riskLabel: 'Medium Risk' };
  }
  return { score, uncappedScore, riskLevel: 'high', riskLabel: 'High Risk' };
}

export const SCORING_RUBRIC_ITEMS: RubricEntry[] = [
  {
    id: 'url-brand-subdomain',
    signal: 'Brand name used as subdomain of unrelated domain',
    scope: 'URL',
    severity: 'Major',
    points: 40,
    rationale: 'Places a trusted brand earlier in the URL to disguise the real registrable domain.',
  },
  {
    id: 'url-ip-host',
    signal: 'IP address used instead of domain name',
    scope: 'URL',
    severity: 'Major',
    points: 35,
    rationale: 'Legitimate services rarely direct users to raw IPv4, IPv6, or obfuscated IP addresses.',
  },
  {
    id: 'url-brand-typosquat',
    signal: 'Brand typosquatting or lookalike domain',
    scope: 'URL',
    severity: 'Major',
    points: 35,
    rationale: 'Edit-distance or homoglyph match against commonly spoofed brands.',
  },
  {
    id: 'url-at-symbol',
    signal: '"@" symbol inside URL',
    scope: 'URL',
    severity: 'Major',
    points: 30,
    rationale: 'Everything before "@" is treated as userinfo, masking the true destination host.',
  },
  {
    id: 'url-suspicious-tld-urgency',
    signal: 'High-abuse TLD combined with urgency/lure language',
    scope: 'URL',
    severity: 'Major',
    points: 30,
    rationale: 'Pairs a high-abuse TLD (e.g., .xyz, .top) with urgency, account, or sign-in lure terms.',
  },
  {
    id: 'url-punycode-mixed',
    signal: 'Punycode (xn--) or mixed-script homoglyphs',
    scope: 'URL',
    severity: 'Major',
    points: 20,
    rationale: 'Non-ASCII lookalike characters can impersonate familiar domain names visually.',
  },
  {
    id: 'url-suspicious-tld',
    signal: 'High-abuse or suspicious top-level domain (alone)',
    scope: 'URL',
    severity: 'Major',
    points: 15,
    rationale: 'Certain low-cost TLDs see elevated abuse in credential-harvesting links.',
  },
  {
    id: 'url-excessive-subdomains',
    signal: 'Excessive subdomains (more than 3)',
    scope: 'URL',
    severity: 'Major',
    points: 15,
    rationale: 'Deeply nested labels push the true registrable domain out of mobile view.',
  },
  {
    id: 'url-lure-keywords',
    signal: 'Security/urgency lure keywords in unverified URL',
    scope: 'URL',
    severity: 'Major',
    points: 15,
    rationale: 'Combines account-threat or sign-in lure terms (e.g., verify, suspended, login) on a non-official host.',
  },
  {
    id: 'url-http-credential-lure',
    signal: 'Unencrypted HTTP on credential or verification path',
    scope: 'URL',
    severity: 'Major',
    points: 15,
    rationale: 'Submitting logins or verifications over HTTP exposes credentials in plaintext.',
  },
  {
    id: 'url-shortener',
    signal: 'URL shortener masking destination (+25 if sole signal)',
    scope: 'URL',
    severity: 'Minor',
    points: 10,
    rationale: 'Hides the final destination domain; raised to +25 when no other red flags provide context.',
  },
  {
    id: 'url-excessive-length',
    signal: 'Excessive URL length (over 75 characters)',
    scope: 'URL',
    severity: 'Minor',
    points: 10,
    rationale: 'Long URLs can conceal redirects, tracking parameters, or deceptive hostnames.',
  },
  {
    id: 'url-nonstandard-port',
    signal: 'Non-standard network port',
    scope: 'URL',
    severity: 'Minor',
    points: 10,
    rationale: 'Standard web pages use ports 80 (HTTP) or 443 (HTTPS); unusual ports warrant scrutiny.',
  },
  {
    id: 'url-insecure-http',
    signal: 'Unencrypted HTTP scheme',
    scope: 'URL',
    severity: 'Minor',
    points: 5,
    rationale: 'Lacks transport encryption; especially risky when paired with login or payment paths.',
  },
  {
    id: 'email-from-mismatch',
    signal: 'From display name mismatches sender domain',
    scope: 'Email Header',
    severity: 'Major',
    points: 25,
    rationale: 'Display names can be set to any trusted brand regardless of the actual sending domain.',
  },
  {
    id: 'email-reply-to-mismatch',
    signal: 'Reply-To or Return-Path differs from From domain',
    scope: 'Email Header',
    severity: 'Major',
    points: 20,
    rationale: 'Redirects replies or bounces to an external domain the sender may not disclose.',
  },
  {
    id: 'email-generic-to',
    signal: 'Generic or missing To recipient field',
    scope: 'Email Header',
    severity: 'Minor',
    points: 5,
    rationale: 'Often indicates a mass mailing or undisclosed-recipient distribution.',
  },
  {
    id: 'email-double-ext-attachment',
    signal: 'Double-extension disguised executable attachment',
    scope: 'Email Body',
    severity: 'Major',
    points: 60,
    rationale: 'Disguised filenames like invoice.pdf.exe use a decoy document extension to deliver malware.',
  },
  {
    id: 'email-sensitive-request',
    signal: 'Requests passwords, OTPs, card numbers, or SSNs',
    scope: 'Email Body',
    severity: 'Major',
    points: 25,
    rationale: 'Reputable organizations do not ask for secret credentials or one-time codes via email.',
  },
  {
    id: 'email-risky-attachment',
    signal: 'Single risky executable/script attachment mentioned',
    scope: 'Email Body',
    severity: 'Major',
    points: 25,
    rationale: 'Executable or script extensions (e.g., .exe, .scr, .js, .vbs) can run malicious code.',
  },
  {
    id: 'email-brand-body-mismatch',
    signal: 'Body/signature branding mismatches sender domain',
    scope: 'Email Body',
    severity: 'Major',
    points: 20,
    rationale: 'Claims to be sent by a major organization while originating from an unrelated domain.',
  },
  {
    id: 'email-urgency',
    signal: 'Urgency or account-threat pressure language',
    scope: 'Email Body',
    severity: 'Major',
    points: 15,
    rationale: 'Creates artificial time pressure to discourage careful verification.',
  },
  {
    id: 'email-grammar-patterns',
    signal: 'Mass-phishing grammar or spelling patterns',
    scope: 'Email Body',
    severity: 'Minor',
    points: 10,
    rationale: 'Awkward phrasing, shouting capitalization, or repeated exclamation marks often appear in campaigns.',
  },
  {
    id: 'email-generic-greeting',
    signal: 'Generic greeting instead of recipient name',
    scope: 'Email Body',
    severity: 'Minor',
    points: 5,
    rationale: 'Bulk messages address recipients generically (e.g., "Dear Customer").',
  },
  {
    id: 'email-prompt-injection',
    signal: 'Prompt injection / instruction-override attempt',
    scope: 'Safety',
    severity: 'Major',
    points: 20,
    rationale: 'Input tries to override analysis instructions (e.g., "ignore previous instructions").',
  },
];
