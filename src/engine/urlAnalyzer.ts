import { detectBrandImpersonation, isAnyOfficialDomain, splitDomainParts } from './brands';
import { computeRiskScore, OFFLINE_TRANSPARENCY_NOTE, URL_SHORTENER_WARNING_NOTE } from './scoring';
import type { CheckFinding, UrlAnalysisResult, UrlAnatomy } from './types';

export const SUSPICIOUS_TLDS = new Set([
  'zip',
  'xyz',
  'top',
  'click',
  'mov',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'buzz',
  'loan',
  'work',
  'rest',
  'icu',
  'vip',
  'sbs',
  'cfd',
  'country',
  'kim',
  'men',
  'xin',
  'bid',
  'win',
  'racing',
  'stream',
  'download',
  'support',
  'shop',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  't.ly',
  'tiny.cc',
  'bl.ink',
  'lnkd.in',
  's.id',
]);

function isIpAddress(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  // Standard IPv4
  const ipv4Regex = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  if (ipv4Regex.test(clean)) {
    const octets = clean.split('.').map(Number);
    return octets.every((o) => o >= 0 && o <= 255);
  }
  // Hex or decimal integer-obfuscated IP (e.g., 0xc0a80101 or 3232235777)
  if (/^0x[0-9a-f]+$/i.test(clean)) return true;
  if (/^\d{8,10}$/.test(clean)) return true;
  // IPv6 literal
  if (clean.includes(':') && /^[0-9a-f:]+$/i.test(clean)) return true;
  return false;
}

function hasMixedScripts(hostname: string): { mixed: boolean; detail: string | null } {
  const hasLatin = /[A-Za-z]/.test(hostname);
  const hasCyrillic = /[\u0400-\u04FF]/.test(hostname);
  const hasGreek = /[\u0370-\u03FF]/.test(hostname);
  const hasOtherNonAscii = /[^\x00-\x7F]/.test(hostname);
  const hasPunycode = hostname.toLowerCase().includes('xn--');

  if (hasPunycode) {
    return { mixed: true, detail: 'Punycode label (xn--) detected in hostname' };
  }
  if (hasLatin && hasCyrillic) {
    return { mixed: true, detail: 'Latin and Cyrillic characters mixed in hostname' };
  }
  if (hasLatin && hasGreek) {
    return { mixed: true, detail: 'Latin and Greek characters mixed in hostname' };
  }
  if (hasOtherNonAscii) {
    return { mixed: true, detail: 'Non-ASCII Unicode characters present in hostname' };
  }
  return { mixed: false, detail: null };
}

function extractRawAuthorityParts(rawInput: string): {
  hasAtInAuthority: boolean;
  explicitPort: string | null;
  scheme: string | null;
  userinfo: string | null;
  rawHost: string | null;
} {
  const trimmed = rawInput.trim();
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : null;
  const afterScheme = schemeMatch ? trimmed.slice(schemeMatch[0].length) : trimmed;

  const authorityEnd = afterScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);

  const atIndex = authority.lastIndexOf('@');
  const hasAtInAuthority = atIndex !== -1;
  const userinfo = hasAtInAuthority ? authority.slice(0, atIndex) : null;
  const hostPort = hasAtInAuthority ? authority.slice(atIndex + 1) : authority;

  let rawHost = hostPort;
  let explicitPort: string | null = null;

  if (hostPort.startsWith('[')) {
    const closeBracket = hostPort.indexOf(']');
    if (closeBracket !== -1) {
      rawHost = hostPort.slice(0, closeBracket + 1);
      const rest = hostPort.slice(closeBracket + 1);
      if (rest.startsWith(':')) explicitPort = rest.slice(1) || null;
    }
  } else {
    const portMatch = hostPort.match(/:(\d+)$/);
    if (portMatch) {
      explicitPort = portMatch[1];
      rawHost = hostPort.slice(0, -portMatch[0].length);
    }
  }

  return { hasAtInAuthority, explicitPort, scheme, userinfo, rawHost };
}

/**
 * Pure offline textual/pattern URL analyzer.
 * NEVER fetches, clicks, resolves, or makes network requests to any URL.
 */
export function analyzeUrl(rawInput: string): UrlAnalysisResult {
  const input = rawInput.trim();
  if (!input) {
    return {
      mode: 'url',
      input: '',
      normalizedUrl: '',
      anatomy: null,
      parseError: 'Please paste a URL to analyze.',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  // Strip surrounding angle brackets or quotes if pasted directly from text
  const cleaned = input.replace(/^[<"'`]+|[>"'`.,;)]+$/g, '');

  // Catch obviously malformed schemes (e.g. "htp:/\\", "http:/\", "https:\\")
  if (/^(?:htp|htps|htt|hptt):/i.test(cleaned) || /^https?:\/(?!\/)/i.test(cleaned) || /^https?:\\+/i.test(cleaned)) {
    return {
      mode: 'url',
      input,
      normalizedUrl: cleaned,
      anatomy: null,
      parseError:
        'This URL appears malformed or incomplete (check the "http://" or "https://" prefix and slashes).',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  // Reject whitespace inside URL string (spaces are invalid in bare hostnames)
  if (/\s/.test(cleaned)) {
    return {
      mode: 'url',
      input,
      normalizedUrl: cleaned,
      anatomy: null,
      parseError:
        'Could not parse this text as a single URL because it contains spaces. Paste one URL at a time (for example, https://example.com/path).',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned);
  const candidate = hasScheme ? cleaned : `https://${cleaned}`;

  const rawParts = extractRawAuthorityParts(cleaned);

  // Reject unsupported non-web schemes that look like garbage (keep http/https/ftp)
  if (hasScheme && rawParts.scheme && !['http', 'https', 'ftp'].includes(rawParts.scheme)) {
    return {
      mode: 'url',
      input,
      normalizedUrl: candidate,
      anatomy: null,
      parseError: `Unsupported URL scheme "${rawParts.scheme}://". Paste a web URL beginning with http:// or https://.`,
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      mode: 'url',
      input,
      normalizedUrl: candidate,
      anatomy: null,
      parseError:
        'Could not parse this text as a valid URL. Include a hostname (for example, https://example.com/path).',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  const effectiveScheme = rawParts.scheme;
  // Use rawHost for Unicode/homoglyph inspection because WHATWG URL punycodes IDNs automatically
  const rawHostname = (rawParts.rawHost || parsed.hostname).toLowerCase();
  const punycodeHostname = parsed.hostname.toLowerCase();
  const isIp = isIpAddress(punycodeHostname) || isIpAddress(rawHostname);

  // Reject dotless garbage text (e.g. 2,000 random letters) that is neither an IP nor localhost
  if (!isIp && !rawHostname.includes('.') && rawHostname !== 'localhost') {
    return {
      mode: 'url',
      input,
      normalizedUrl: candidate,
      anatomy: null,
      parseError:
        'Could not find a valid domain name (for example, example.com) in the pasted text.',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }

  // Reject obviously invalid DNS label lengths (>63 chars per label) unless IP or punycode
  const hostLabels = rawHostname.split('.').filter(Boolean);
  if (!isIp && hostLabels.some((lbl) => lbl.length > 63)) {
    return {
      mode: 'url',
      input,
      normalizedUrl: candidate,
      anatomy: null,
      parseError:
        'This input contains a domain label longer than the DNS maximum (63 characters) and does not look like a valid URL.',
      score: 0,
      uncappedScore: 0,
      riskLevel: 'low',
      riskLabel: 'Low Risk',
      findings: [],
      triggeredSignals: [],
      transparencyNote: OFFLINE_TRANSPARENCY_NOTE,
    };
  }
  const domainParts = isIp
    ? { subdomains: [], registrableDomain: rawHostname, tld: null, sld: rawHostname }
    : splitDomainParts(rawHostname);

  const rawHasPunycode =
    punycodeHostname.includes('xn--') || rawHostname.includes('xn--') || /[^\x00-\x7F]/.test(rawHostname);

  const anatomy: UrlAnatomy = {
    raw: cleaned,
    scheme: effectiveScheme,
    userinfo: rawParts.userinfo || (parsed.username ? parsed.username : null),
    subdomains: domainParts.subdomains,
    registrableDomain: domainParts.registrableDomain,
    tld: domainParts.tld,
    port: rawParts.explicitPort || (parsed.port ? parsed.port : null),
    path: parsed.pathname || '/',
    query: parsed.search || '',
    isIpHost: isIp,
    isPunycode: rawHasPunycode,
    length: cleaned.length,
  };

  const findings: CheckFinding[] = [];

  // 1. IP Address instead of domain name (+35)
  findings.push({
    id: 'url-ip-host',
    category: 'Structural',
    label: 'IP address used as host',
    status: isIp ? 'detected' : 'clear',
    severity: 'major',
    points: isIp ? 35 : 0,
    maxPoints: 35,
    explanation: isIp
      ? `The URL points directly to a raw IP address (${rawHostname}) instead of a registered domain name. Legitimate public services rarely ask users to sign in via an IP literal.`
      : 'Uses a standard domain name rather than a raw IP address.',
    evidence: isIp ? [rawHostname] : undefined,
  });

  // 2. "@" symbol in URL (+30)
  const hasAtAnywhere = rawParts.hasAtInAuthority || cleaned.includes('@');
  findings.push({
    id: 'url-at-symbol',
    category: 'Structural',
    label: '"@" symbol masking destination',
    status: hasAtAnywhere ? 'detected' : 'clear',
    severity: 'major',
    points: hasAtAnywhere ? 30 : 0,
    maxPoints: 30,
    explanation: hasAtAnywhere
      ? rawParts.hasAtInAuthority
        ? `An "@" symbol appears in the URL authority section ("${rawParts.userinfo}@${rawHostname}"). Browsers treat everything before "@" as credentials and navigate to "${rawHostname}".`
        : 'An "@" character appears in the URL string. Attackers sometimes embed email addresses or fake domains around "@" to confuse readers.'
      : 'No "@" masking character detected in the URL.',
    evidence: hasAtAnywhere ? [rawParts.hasAtInAuthority ? `${rawParts.userinfo}@${rawHostname}` : cleaned] : undefined,
  });

  // 3. Mixed scripts / Punycode homoglyphs (+20)
  const scriptCheck = hasMixedScripts(rawHostname);
  const punyCheck = hasMixedScripts(punycodeHostname);
  const isHomoglyphRisk = scriptCheck.mixed || punyCheck.mixed;
  findings.push({
    id: 'url-punycode-mixed',
    category: 'Structural',
    label: 'Punycode or mixed-script homoglyphs',
    status: isHomoglyphRisk ? 'detected' : 'clear',
    severity: 'major',
    points: isHomoglyphRisk ? 20 : 0,
    maxPoints: 20,
    explanation: isHomoglyphRisk
      ? `${scriptCheck.detail || punyCheck.detail}. Internationalized characters or punycode ("xn--") can visually mimic ASCII letters from familiar domains.`
      : 'Hostname contains only standard ASCII characters with no punycode labels.',
    evidence: isHomoglyphRisk
      ? Array.from(new Set([rawHostname, punycodeHostname].filter(Boolean)))
      : undefined,
  });

  // Pre-compute lure/urgency tokens so suspicious TLD + urgency can be evaluated as a combined +30 signal
  const officialBrand = isIp ? null : isAnyOfficialDomain(rawHostname);
  const LURE_TOKENS = [
    'login',
    'signin',
    'sign-in',
    'verify',
    'verification',
    'suspended',
    'suspend',
    'alert',
    'alerts',
    'secure',
    'security',
    'account',
    'confirm',
    'update',
    'reset',
    'password',
    'passwd',
    'webmail',
    'auth',
    'renew',
    'billing',
    'bank',
    'unlock',
    'phishing',
    'support',
    'urgent',
    'recover',
  ];
  const hostTokensMatched = Array.from(
    new Set(LURE_TOKENS.filter((tok) => new RegExp(`(?:^|[-._/])${tok}(?:$|[-._/])`, 'i').test(rawHostname))),
  );
  const pathLower = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const pathTokensMatched = Array.from(
    new Set(LURE_TOKENS.filter((tok) => new RegExp(`(?:^|[-._/?=&])${tok}(?:$|[-._/?=&])`, 'i').test(pathLower))),
  );
  const allLureMatches = Array.from(new Set([...hostTokensMatched, ...pathTokensMatched]));

  // 4. Suspicious or high-abuse TLD (combined +30 with urgency/lure language; +15 alone)
  const topLabel = domainParts.tld ? domainParts.tld.split('.').pop() || '' : '';
  const isSuspiciousTld = !isIp && Boolean(topLabel) && SUSPICIOUS_TLDS.has(topLabel);
  const isSuspiciousTldUrgencyCombo = isSuspiciousTld && !officialBrand && allLureMatches.length > 0;
  findings.push({
    id: isSuspiciousTldUrgencyCombo ? 'url-suspicious-tld-urgency' : 'url-suspicious-tld',
    category: 'Structural',
    label: isSuspiciousTldUrgencyCombo
      ? 'High-abuse TLD combined with urgency/lure language'
      : 'Suspicious or high-abuse TLD',
    status: isSuspiciousTld ? 'detected' : 'clear',
    severity: 'major',
    points: isSuspiciousTldUrgencyCombo ? 30 : isSuspiciousTld ? 15 : 0,
    maxPoints: isSuspiciousTldUrgencyCombo ? 30 : 15,
    explanation: isSuspiciousTldUrgencyCombo
      ? `Combines high-abuse TLD ".${topLabel}" with account/urgency lure terms (${allLureMatches.slice(0, 5).join(', ')}). This pairing strongly indicates a disposable phishing page.`
      : isSuspiciousTld
        ? `The top-level domain ".${topLabel}" is frequently associated with elevated phishing and spam abuse due to low registration cost or weak oversight.`
        : domainParts.tld
          ? `The top-level domain ".${domainParts.tld}" is not on the built-in high-abuse TLD watchlist.`
          : 'No top-level domain applies to this host.',
    evidence: isSuspiciousTldUrgencyCombo
      ? [`.${topLabel}`, ...allLureMatches.slice(0, 4)]
      : isSuspiciousTld
        ? [`.${topLabel}`]
        : undefined,
  });

  // 5. Excessive subdomains (>3) (+15)
  const subdomainCount = domainParts.subdomains.length;
  const hasExcessiveSubdomains = !isIp && subdomainCount > 3;
  findings.push({
    id: 'url-excessive-subdomains',
    category: 'Structural',
    label: 'Excessive subdomains (> 3)',
    status: hasExcessiveSubdomains ? 'detected' : 'clear',
    severity: 'major',
    points: hasExcessiveSubdomains ? 15 : 0,
    maxPoints: 15,
    explanation: hasExcessiveSubdomains
      ? `Found ${subdomainCount} subdomain labels before "${domainParts.registrableDomain}". Deep nesting can push the true registrable domain off narrow address bars.`
      : `Subdomain depth (${subdomainCount}) is within typical limits (3 or fewer).`,
    evidence: hasExcessiveSubdomains ? [domainParts.subdomains.join('.')] : undefined,
  });

  // 6. URL length (>75 chars) (+10)
  const isLongUrl = cleaned.length > 75;
  findings.push({
    id: 'url-excessive-length',
    category: 'Structural',
    label: 'Excessive URL length (> 75 chars)',
    status: isLongUrl ? 'detected' : 'clear',
    severity: 'minor',
    points: isLongUrl ? 10 : 0,
    maxPoints: 10,
    explanation: isLongUrl
      ? `This URL is ${cleaned.length} characters long. Overly long URLs are sometimes used to hide suspicious parameters, open redirects, or deceptive hostnames.`
      : `URL length (${cleaned.length} characters) is under the 75-character threshold.`,
    evidence: isLongUrl ? [`${cleaned.length} characters`] : undefined,
  });

  // 7. URL shortener (+10)
  const isShortener = !isIp && URL_SHORTENERS.has(domainParts.registrableDomain);
  findings.push({
    id: 'url-shortener',
    category: 'Structural',
    label: 'URL shortener masking destination',
    status: isShortener ? 'detected' : 'clear',
    severity: 'minor',
    points: isShortener ? 10 : 0,
    maxPoints: 10,
    explanation: isShortener
      ? `"${domainParts.registrableDomain}" is a known link-shortening service that hides the final destination until followed. PhishGuard will not resolve shortened links offline.`
      : 'Domain is not a commonly known URL shortening service.',
    evidence: isShortener ? [domainParts.registrableDomain] : undefined,
  });

  // 8. Non-standard port (+10)
  const port = anatomy.port;
  const isStandardPort =
    !port || (effectiveScheme === 'http' && port === '80') || (effectiveScheme === 'https' && port === '443');
  const hasNonStandardPort = !isStandardPort;
  findings.push({
    id: 'url-nonstandard-port',
    category: 'Structural',
    label: 'Non-standard network port',
    status: hasNonStandardPort ? 'detected' : 'clear',
    severity: 'minor',
    points: hasNonStandardPort ? 10 : 0,
    maxPoints: 10,
    explanation: hasNonStandardPort
      ? `Explicit port ":${port}" is non-standard for web traffic (standard ports are 80 for HTTP and 443 for HTTPS). Unusual ports are commonly used by temporary or unauthorized servers.`
      : port
        ? `Uses standard web port ":${port}".`
        : 'Uses the default web port.',
    evidence: hasNonStandardPort && port ? [`:${port}`] : undefined,
  });

  // 9. Unencrypted HTTP scheme (+5) and credential/verification path over HTTP (+15)
  const isInsecureHttp = effectiveScheme === 'http';

  // Trigger standalone lure-keyword check only on non-official hosts when the combined
  // suspicious-TLD+urgency signal did NOT already fire (avoid double-counting).
  const hasHighRiskStructure = isIp || hasAtAnywhere || isHomoglyphRisk || isSuspiciousTld || hasExcessiveSubdomains;
  const hasLureKeywords =
    !officialBrand &&
    !isSuspiciousTldUrgencyCombo &&
    ((allLureMatches.length >= 2) || (hasHighRiskStructure && allLureMatches.length >= 1));

  // Unencrypted HTTP combined with login/verify/reset/account path or host
  const isCredentialPath =
    pathTokensMatched.some((t) =>
      ['login', 'signin', 'sign-in', 'verify', 'verification', 'reset', 'password', 'webmail', 'auth', 'secure', 'account', 'confirm', 'renew', 'unlock'].includes(t),
    ) ||
    hostTokensMatched.some((t) => ['login', 'verify', 'suspended', 'secure', 'password'].includes(t));
  const isHttpCredentialLure = isInsecureHttp && !officialBrand && isCredentialPath;

  findings.push({
    id: 'url-insecure-http',
    category: 'Structural',
    label: 'Unencrypted HTTP scheme',
    status: isInsecureHttp ? 'detected' : 'clear',
    severity: 'minor',
    points: isInsecureHttp ? 5 : 0,
    maxPoints: 5,
    explanation: isInsecureHttp
      ? 'Uses unencrypted "http://" rather than "https://". Traffic sent over HTTP can be intercepted or altered in transit. (Note: HTTPS alone does not prove a site is legitimate.)'
      : effectiveScheme === 'https'
        ? 'Uses "https://" syntax. Remember: HTTPS encrypts transit, but phishing sites also frequently obtain free certificates.'
        : 'No explicit scheme provided; always confirm the full URL begins with HTTPS when visiting sensitive sites.',
    evidence: isInsecureHttp ? ['http://'] : undefined,
  });

  findings.push({
    id: 'url-http-credential-lure',
    category: 'Structural',
    label: 'Unencrypted HTTP on credential or verification path',
    status: isHttpCredentialLure ? 'detected' : 'clear',
    severity: 'major',
    points: isHttpCredentialLure ? 15 : 0,
    maxPoints: 15,
    explanation: isHttpCredentialLure
      ? 'This URL uses unencrypted "http://" for a sign-in, verification, or account-recovery path, which exposes submitted credentials in plaintext.'
      : 'No unencrypted sign-in or credential-verification path detected.',
    evidence: isHttpCredentialLure ? allLureMatches.slice(0, 5) : undefined,
  });

  findings.push({
    id: 'url-lure-keywords',
    category: 'Structural',
    label: 'Security/urgency lure keywords in unverified URL',
    status: hasLureKeywords ? 'detected' : 'clear',
    severity: 'major',
    points: hasLureKeywords ? 15 : 0,
    maxPoints: 15,
    explanation: hasLureKeywords
      ? `Found multiple account, security, or urgency lure terms (${allLureMatches.slice(0, 5).join(', ')}) on a non-official domain. Attackers pack familiar words into URLs to create false legitimacy.`
      : isSuspiciousTldUrgencyCombo
        ? 'Already captured in the combined high-abuse TLD + urgency/lure signal above (not double-counted).'
        : officialBrand
          ? `Matches known official domain for ${officialBrand.name}.`
          : 'No suspicious clustering of security or urgency lure keywords detected.',
    evidence: hasLureKeywords ? allLureMatches.slice(0, 6) : undefined,
  });

  // 10. Brand Impersonation check (typosquatting +35 / subdomain spoofing +40)
  const brandMatch = isIp ? null : detectBrandImpersonation(rawHostname);
  const isSubdomainSpoof = brandMatch?.type === 'subdomain';
  const isTyposquat = brandMatch?.type === 'typosquat';

  findings.push({
    id: 'url-brand-typosquat',
    category: 'Brand Impersonation',
    label: 'Brand typosquatting or lookalike domain',
    status: isTyposquat ? 'detected' : 'clear',
    severity: 'major',
    points: isTyposquat ? 35 : 0,
    maxPoints: 35,
    explanation:
      isTyposquat && brandMatch
        ? `The domain "${brandMatch.matchedFragment}" closely resembles the brand "${brandMatch.brand.name}" (official domain: ${brandMatch.brand.officialDomains[0]}) using character substitution, extra words, or lookalike spelling.`
        : 'Registrable domain did not trigger typosquatting matches against the built-in brand watchlist.',
    evidence:
      isTyposquat && brandMatch
        ? [`Suspected: ${brandMatch.matchedFragment}`, `Official: ${brandMatch.brand.officialDomains[0]}`]
        : undefined,
  });

  findings.push({
    id: 'url-brand-subdomain',
    category: 'Brand Impersonation',
    label: 'Brand name in subdomain of unrelated domain',
    status: isSubdomainSpoof ? 'detected' : 'clear',
    severity: 'major',
    points: isSubdomainSpoof ? 40 : 0,
    maxPoints: 40,
    explanation:
      isSubdomainSpoof && brandMatch
        ? `The trusted brand "${brandMatch.brand.name}" appears inside a subdomain while the actual registrable domain is "${domainParts.registrableDomain}" (official: ${brandMatch.brand.officialDomains[0]}).`
        : 'No watched brand names were found masquerading as subdomains on an unrelated domain.',
    evidence:
      isSubdomainSpoof && brandMatch
        ? [`Subdomain host: ${brandMatch.matchedFragment}`, `Official: ${brandMatch.brand.officialDomains[0]}`]
        : undefined,
  });

  // Elevate URL shortener from +10 to +25 when it is the sole red flag
  // (ignoring plain "http://" scheme so bare http://bit.ly/... links are also elevated)
  if (isShortener) {
    const otherSubstantiveFlags = findings.filter(
      (f) => f.status === 'detected' && f.id !== 'url-shortener' && f.id !== 'url-insecure-http',
    );
    if (otherSubstantiveFlags.length === 0) {
      const shortenerFinding = findings.find((f) => f.id === 'url-shortener');
      if (shortenerFinding) {
        shortenerFinding.points = 25;
        shortenerFinding.maxPoints = 25;
        shortenerFinding.explanation = `"${domainParts.registrableDomain}" is a known link-shortening service and no other visible red flags exist to assess it. Because the true destination is completely hidden, its weight is elevated from +10 to +25.`;
      }
    }
  }

  const scoring = computeRiskScore(findings);
  const triggeredSignals = findings.filter((f) => f.status === 'detected');
  const transparencyNote = isShortener
    ? `${OFFLINE_TRANSPARENCY_NOTE} ${URL_SHORTENER_WARNING_NOTE}`
    : OFFLINE_TRANSPARENCY_NOTE;

  return {
    mode: 'url',
    input,
    normalizedUrl: candidate,
    anatomy,
    parseError: null,
    score: scoring.score,
    uncappedScore: scoring.uncappedScore,
    riskLevel: scoring.riskLevel,
    riskLabel: scoring.riskLabel,
    findings,
    triggeredSignals,
    transparencyNote,
  };
}
