export interface BrandDefinition {
  name: string;
  keyword: string;
  officialDomains: string[];
  aliases?: string[];
}

export const COMMON_BRANDS: BrandDefinition[] = [
  { name: 'PayPal', keyword: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
  {
    name: 'Amazon',
    keyword: 'amazon',
    officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.ca', 'amazon.de', 'amazon.in', 'aws.amazon.com'],
  },
  {
    name: 'Microsoft',
    keyword: 'microsoft',
    officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'azure.com'],
    aliases: ['office365', 'outlook', 'onedrive'],
  },
  {
    name: 'Apple',
    keyword: 'apple',
    officialDomains: ['apple.com', 'icloud.com', 'me.com'],
    aliases: ['icloud'],
  },
  {
    name: 'Google',
    keyword: 'google',
    officialDomains: ['google.com', 'gmail.com', 'youtube.com', 'google.co.uk', 'withgoogle.com'],
    aliases: ['gmail'],
  },
  {
    name: 'Meta / Facebook',
    keyword: 'facebook',
    officialDomains: ['facebook.com', 'meta.com', 'instagram.com', 'whatsapp.com', 'fb.com'],
    aliases: ['instagram', 'whatsapp'],
  },
  { name: 'Netflix', keyword: 'netflix', officialDomains: ['netflix.com'] },
  { name: 'Chase', keyword: 'chase', officialDomains: ['chase.com', 'jpmorganchase.com'] },
  {
    name: 'Bank of America',
    keyword: 'bankofamerica',
    officialDomains: ['bankofamerica.com', 'bofa.com'],
    aliases: ['bofa'],
  },
  { name: 'Wells Fargo', keyword: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
  { name: 'Citibank', keyword: 'citibank', officialDomains: ['citi.com', 'citibank.com'], aliases: ['citi'] },
  { name: 'HSBC', keyword: 'hsbc', officialDomains: ['hsbc.com', 'hsbc.co.uk'] },
  { name: 'Barclays', keyword: 'barclays', officialDomains: ['barclays.co.uk', 'barclays.com'] },
  { name: 'Capital One', keyword: 'capitalone', officialDomains: ['capitalone.com'] },
  { name: 'American Express', keyword: 'americanexpress', officialDomains: ['americanexpress.com', 'amex.com'], aliases: ['amex'] },
  { name: 'USPS', keyword: 'usps', officialDomains: ['usps.com'] },
  { name: 'FedEx', keyword: 'fedex', officialDomains: ['fedex.com'] },
  { name: 'DHL', keyword: 'dhl', officialDomains: ['dhl.com', 'dhl.de'] },
  { name: 'UPS', keyword: 'ups', officialDomains: ['ups.com'] },
  { name: 'LinkedIn', keyword: 'linkedin', officialDomains: ['linkedin.com'] },
  { name: 'Dropbox', keyword: 'dropbox', officialDomains: ['dropbox.com'] },
  { name: 'Adobe', keyword: 'adobe', officialDomains: ['adobe.com'] },
  { name: 'Stripe', keyword: 'stripe', officialDomains: ['stripe.com'] },
  { name: 'Coinbase', keyword: 'coinbase', officialDomains: ['coinbase.com'] },
  { name: 'Binance', keyword: 'binance', officialDomains: ['binance.com'] },
  { name: 'IRS', keyword: 'irs', officialDomains: ['irs.gov'] },
  { name: 'DocuSign', keyword: 'docusign', officialDomains: ['docusign.com', 'docusign.net'] },
  { name: 'GitHub', keyword: 'github', officialDomains: ['github.com'] },
  { name: 'Slack', keyword: 'slack', officialDomains: ['slack.com'] },
];

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.nz',
  'co.in',
  'net.in',
  'org.in',
  'co.jp',
  'com.br',
  'com.mx',
  'com.sg',
  'com.hk',
  'co.za',
  'com.cn',
  'com.tr',
  'co.kr',
  'eu.org',
]);

export function splitDomainParts(hostname: string): {
  subdomains: string[];
  registrableDomain: string;
  tld: string | null;
  sld: string;
} {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  const labels = clean.split('.').filter(Boolean);

  if (labels.length === 0) {
    return { subdomains: [], registrableDomain: clean, tld: null, sld: '' };
  }
  if (labels.length === 1) {
    return { subdomains: [], registrableDomain: labels[0], tld: null, sld: labels[0] };
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const tldLength = MULTI_PART_TLDS.has(lastTwo) && labels.length >= 3 ? 2 : 1;

  const tld = labels.slice(labels.length - tldLength).join('.');
  const sld = labels[labels.length - tldLength - 1];
  const registrableDomain = `${sld}.${tld}`;
  const subdomains = labels.slice(0, labels.length - tldLength - 1);

  return { subdomains, registrableDomain, tld, sld };
}

export function isOfficialDomainForBrand(hostname: string, brand: BrandDefinition): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  return brand.officialDomains.some((official) => clean === official || clean.endsWith(`.${official}`));
}

export function isAnyOfficialDomain(hostname: string): BrandDefinition | null {
  for (const brand of COMMON_BRANDS) {
    if (isOfficialDomainForBrand(hostname, brand)) {
      return brand;
    }
  }
  return null;
}

const CONFUSABLE_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '6': 'g',
  '7': 't',
  '8': 'b',
  '@': 'a',
  '$': 's',
  // Cyrillic homoglyphs
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0456': 'i',
  '\u0455': 's',
  '\u0458': 'j',
  '\u04cf': 'l',
  // Greek homoglyphs
  '\u03b1': 'a',
  '\u03bf': 'o',
  '\u03c1': 'p',
  '\u03b5': 'e',
  '\u03b9': 'i',
  '\u03bd': 'v',
};

export function normalizeHomoglyphs(input: string): string {
  let out = input.toLowerCase();
  out = out.replace(/rn/g, 'm');
  out = out.replace(/vv/g, 'w');
  out = out.replace(/cl/g, 'd');
  let mapped = '';
  for (const ch of out) {
    mapped += CONFUSABLE_MAP[ch] ?? ch;
  }
  return mapped;
}

export function normalizeHomoglyphsVariantI(input: string): string {
  return normalizeHomoglyphs(input).replace(/1/g, 'i').replace(/l/g, 'i');
}

export function damerauLevenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

export interface BrandImpersonationMatch {
  type: 'typosquat' | 'subdomain';
  brand: BrandDefinition;
  matchedFragment: string;
  distance?: number;
}

const SHORT_BRAND_GUARD = new Set(['irs', 'dhl', 'ups', 'citi', 'bofa', 'amex']);

export function detectBrandImpersonation(hostname: string): BrandImpersonationMatch | null {
  const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
  const { subdomains, sld, registrableDomain } = splitDomainParts(cleanHost);
  const subString = subdomains.join('.');

  // If it truly belongs to one of the brand's official domains, never flag.
  if (isAnyOfficialDomain(cleanHost)) {
    return null;
  }

  // 1) Check if a brand appears inside the subdomain of an unrelated registrable domain
  for (const brand of COMMON_BRANDS) {
    const keywords = [brand.keyword, ...(brand.aliases ?? [])];
    for (const kw of keywords) {
      if (kw.length <= 3) {
        const labelHit = subdomains.some((label) => {
          const norm = normalizeHomoglyphs(label);
          return norm === kw || label.split(/[-_]/).includes(kw);
        });
        if (labelHit && !isOfficialDomainForBrand(cleanHost, brand)) {
          return {
            type: 'subdomain',
            brand,
            matchedFragment: `${subString}.${registrableDomain}`,
          };
        }
      } else {
        const normSub = normalizeHomoglyphs(subString);
        if (
          (subString.includes(kw) || normSub.includes(kw)) &&
          !isOfficialDomainForBrand(cleanHost, brand)
        ) {
          return {
            type: 'subdomain',
            brand,
            matchedFragment: `${subString}.${registrableDomain}`,
          };
        }
      }
    }
  }

  // 2) Check SLD for exact embedded brand combo (e.g. paypal-security.com, amazon-verify.net)
  //    or typosquatting via homoglyph normalization + Damerau-Levenshtein distance
  const sldTokens = sld.split(/[-_]+/).filter(Boolean);
  const normalizedSld = normalizeHomoglyphs(sld);
  const normalizedSldCompact = normalizedSld.replace(/[-_]/g, '');

  for (const brand of COMMON_BRANDS) {
    if (isOfficialDomainForBrand(cleanHost, brand)) continue;
    const keywords = [brand.keyword, ...(brand.aliases ?? [])];

    for (const kw of keywords) {
      // Exact brand token inside hyphenated unrelated domain (e.g. "paypal-verify-login")
      if (sldTokens.length > 1) {
        for (const token of sldTokens) {
          const normToken = normalizeHomoglyphs(token);
          const normTokenI = normalizeHomoglyphsVariantI(token);
          const kwI = kw.replace(/l/g, 'i');

          if (token === kw || normToken === kw || normTokenI === kwI) {
            // Avoid matching generic short words unless exact with hyphens like "irs-refund"
            if (SHORT_BRAND_GUARD.has(kw) && token !== kw) continue;
            return {
              type: 'typosquat',
              brand,
              matchedFragment: registrableDomain,
              distance: token === kw ? 0 : 1,
            };
          }

          if (kw.length >= 5) {
            const dist = Math.min(
              damerauLevenshtein(token, kw),
              damerauLevenshtein(normToken, kw),
              damerauLevenshtein(normTokenI, kwI),
            );
            const maxAllowed = kw.length >= 7 ? 2 : 1;
            if (dist <= maxAllowed && Math.abs(token.length - kw.length) <= 2) {
              return {
                type: 'typosquat',
                brand,
                matchedFragment: registrableDomain,
                distance: dist,
              };
            }
          }
        }
      }

      // Single-label SLD direct typosquat or brand prefix/suffix (e.g. paypa1.com, paypalverify.com)
      if (kw.length >= 4 && sld !== kw) {
        // Contains normalized keyword inside a longer single-label SLD
        if (
          kw.length >= 5 &&
          (normalizedSldCompact.includes(kw) ||
            normalizeHomoglyphsVariantI(sld).includes(kw.replace(/l/g, 'i')))
        ) {
          return {
            type: 'typosquat',
            brand,
            matchedFragment: registrableDomain,
            distance: sld.includes(kw) ? 0 : 1,
          };
        }

        // Direct edit-distance check against SLD
        const rawDist = damerauLevenshtein(sld, kw);
        const normDist = damerauLevenshtein(normalizedSld, kw);
        const normIDist = damerauLevenshtein(normalizeHomoglyphsVariantI(sld), kw.replace(/l/g, 'i'));
        const bestDist = Math.min(rawDist, normDist, normIDist);
        const maxDist = kw.length >= 7 ? 2 : 1;

        if (bestDist <= maxDist && Math.abs(sld.length - kw.length) <= 2) {
          // Guard against unrelated short 4-letter English words colliding with short brands
          if (kw.length === 4 && rawDist === 1 && normDist === 1) {
            continue;
          }
          return {
            type: 'typosquat',
            brand,
            matchedFragment: registrableDomain,
            distance: bestDist,
          };
        }
      }
    }
  }

  return null;
}

export function detectBrandsMentionedInText(text: string): BrandDefinition[] {
  const lower = text.toLowerCase();
  const matched: BrandDefinition[] = [];

  for (const brand of COMMON_BRANDS) {
    // Match brand display name or primary keyword as whole word
    const candidates = new Set([brand.name.toLowerCase(), brand.keyword]);
    if (brand.name === 'Meta / Facebook') {
      candidates.clear();
      candidates.add('facebook');
      candidates.add('meta');
      candidates.add('instagram');
      candidates.add('whatsapp');
    }

    let found = false;
    for (const c of candidates) {
      // Avoid noisy false matches for very short uppercase acronyms when lowercased in prose
      if (c === 'irs' || c === 'dhl' || c === 'ups') {
        const upperRegex = new RegExp(`\\b${c.toUpperCase()}\\b`);
        if (upperRegex.test(text)) {
          found = true;
          break;
        }
      } else if (c === 'apple') {
        // Require capitalized "Apple" or "Apple ID" / "iCloud" so "apple pie" doesn't trigger
        if (/\bApple\b/.test(text) || /\biCloud\b/i.test(text)) {
          found = true;
          break;
        }
      } else if (c === 'chase') {
        if (/\bChase\s+(Bank|Card|Support|Alert|Account|Security)\b/i.test(text) || /\bJPMorgan\s+Chase\b/i.test(text)) {
          found = true;
          break;
        }
      } else if (c === 'meta') {
        if (/\bMeta\s+(Support|Security|Account|Pay|Verified)\b/.test(text)) {
          found = true;
          break;
        }
      } else if (c === 'stripe') {
        if (/\bStripe\b/.test(text)) {
          found = true;
          break;
        }
      } else if (c === 'slack') {
        if (/\bSlack\b/.test(text)) {
          found = true;
          break;
        }
      } else {
        const escaped = c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(`\\b${escaped}\\b`, 'i');
        if (re.test(lower)) {
          found = true;
          break;
        }
      }
    }
    if (found) matched.push(brand);
  }

  return matched;
}
