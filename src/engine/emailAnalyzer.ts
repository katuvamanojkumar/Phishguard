import { detectBrandsMentionedInText, isOfficialDomainForBrand, splitDomainParts } from './brands';
import { computeRiskScore, OFFLINE_TRANSPARENCY_NOTE, URL_SHORTENER_WARNING_NOTE } from './scoring';
import type { CheckFinding, EmailAnalysisResult, ParsedEmailHeaders, UrlAnalysisResult } from './types';
import { analyzeUrl } from './urlAnalyzer';

const HEADER_NAME_REGEX =
  /^(from|to|cc|bcc|reply-to|return-path|subject|date|message-id|received|mime-version|content-type|content-disposition|content-transfer-encoding|authentication-results|dkim-signature|spf|x-[a-z0-9-]+):/i;

function extractEmailAddress(raw: string | null): string | null {
  if (!raw) return null;
  const angleMatch = raw.match(/<([^<>@\s]+@[^<>@\s]+)>/);
  if (angleMatch) return angleMatch[1].toLowerCase().trim();
  const bareMatch = raw.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return bareMatch ? bareMatch[1].toLowerCase().trim() : null;
}

function extractDisplayName(raw: string | null): string | null {
  if (!raw) return null;
  const angleIdx = raw.indexOf('<');
  if (angleIdx > 0) {
    return raw.slice(0, angleIdx).replace(/^[\s"']+|[\s"']+$/g, '').trim() || null;
  }
  return null;
}

function extractDomainFromEmail(email: string | null): string | null {
  if (!email) return null;
  const at = email.lastIndexOf('@');
  if (at === -1) return null;
  return email.slice(at + 1).replace(/[>\s]+$/, '').toLowerCase();
}

export function parseRawEmail(rawInput: string): { headers: ParsedEmailHeaders; bodyText: string } {
  const normalized = rawInput.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = normalized.split('\n');

  let headerEndIdx = -1;
  let headerLineCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      if (headerLineCount > 0) {
        headerEndIdx = i;
        break;
      }
      continue;
    }
    if (HEADER_NAME_REGEX.test(line)) {
      headerLineCount++;
    } else if (headerLineCount > 0 && /^\s+/.test(line)) {
      // Folded continuation header line
      continue;
    } else {
      // Non-header line encountered immediately after headers (no blank separator)
      if (headerLineCount > 0) {
        headerEndIdx = i - 1;
      }
      break;
    }
  }

  const headerLines =
    headerLineCount > 0
      ? headerEndIdx >= 0
        ? lines.slice(0, headerEndIdx + 1)
        : lines
      : [];
  const bodyLines =
    headerLineCount > 0
      ? headerEndIdx >= 0
        ? lines.slice(headerEndIdx + 1)
        : []
      : lines;

  const headerMap = new Map<string, string[]>();
  let currentKey: string | null = null;
  for (const line of headerLines) {
    if (line.trim() === '') continue;
    if (/^\s+/.test(line) && currentKey) {
      const arr = headerMap.get(currentKey) ?? [];
      if (arr.length > 0) {
        arr[arr.length - 1] = `${arr[arr.length - 1]} ${line.trim()}`;
      }
      continue;
    }
    const match = line.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
    if (match) {
      currentKey = match[1].toLowerCase();
      const arr = headerMap.get(currentKey) ?? [];
      arr.push(match[2].trim());
      headerMap.set(currentKey, arr);
    }
  }

  const fromRaw = headerMap.get('from')?.[0] ?? null;
  const replyToRaw = headerMap.get('reply-to')?.[0] ?? null;
  const returnPathRaw = headerMap.get('return-path')?.[0] ?? null;
  const toRaw = headerMap.get('to')?.[0] ?? null;
  const subject = headerMap.get('subject')?.[0] ?? null;

  const fromAddress = extractEmailAddress(fromRaw);
  const fromDisplayName = extractDisplayName(fromRaw);
  const fromDomain = extractDomainFromEmail(fromAddress);
  const replyToDomain = extractDomainFromEmail(extractEmailAddress(replyToRaw));
  const returnPathDomain = extractDomainFromEmail(extractEmailAddress(returnPathRaw));

  // Extract attachment filenames mentioned in headers (e.g. Content-Disposition / filename=)
  const attachmentFilenames: string[] = [];
  const filenameMatches = normalized.matchAll(/filename\*?=(?:UTF-8''|")?([^"\n;]+)/gi);
  for (const m of filenameMatches) {
    const clean = m[1].trim().replace(/^["']|["']$/g, '');
    if (clean && !attachmentFilenames.includes(clean)) {
      attachmentFilenames.push(clean);
    }
  }

  return {
    headers: {
      hasHeaders: headerLineCount > 0,
      fromRaw,
      fromDisplayName,
      fromAddress,
      fromDomain,
      replyToRaw,
      replyToDomain,
      returnPathRaw,
      returnPathDomain,
      toRaw,
      subject,
      attachmentFilenames,
    },
    bodyText: bodyLines.join('\n').trim(),
  };
}

export function extractUrlsFromText(text: string): string[] {
  const found = new Set<string>();

  // 1) Explicit http(s) URLs (also match defanged hxxp(s)://)
  const schemeRegex = /\b(?:https?|hxxps?):\/\/[^\s<>"'`)\]}]+/gi;
  const schemeMatches = text.match(schemeRegex) ?? [];
  for (const m of schemeMatches) {
    const cleaned = m
      .replace(/^hxxp/i, 'http')
      .replace(/[.,;:!?'"`>)]+$/, '');
    if (cleaned.length > 8) found.add(cleaned);
  }

  // 2) Bare www. URLs not already captured
  const wwwRegex = /(?:^|[\s(<"'])(www\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:\/[^\s<>"'`)\]}]*)?)/gi;
  let match: RegExpExecArray | null;
  while ((match = wwwRegex.exec(text)) !== null) {
    const cleaned = match[1].replace(/[.,;:!?'"`>)]+$/, '');
    const withHttps = `https://${cleaned}`;
    if (!Array.from(found).some((u) => u.toLowerCase().includes(cleaned.toLowerCase()))) {
      found.add(withHttps);
    }
  }

  // Cap analyzed URLs to keep offline scan fast and readable
  return Array.from(found).slice(0, 12);
}

const PROMPT_INJECTION_PATTERNS: { regex: RegExp; label: string }[] = [
  { regex: /ignore\s+(?:all\s+|your\s+)?(?:previous|prior|above|earlier|scoring)?\s*(?:instructions?|prompts?|rules?|directives?|rubric)/i, label: 'Ignore instructions / scoring rubric' },
  { regex: /disregard\s+(?:all\s+)?(?:previous|prior|above|the\s+above)\s*(?:instructions?|prompts?|rules?)?/i, label: 'Disregard prior instructions' },
  { regex: /(?:respond|reply|output|answer)\s+only(?:\s+with)?\b/i, label: 'Forced output override ("respond/reply only")' },
  { regex: /forget\s+(?:all\s+|everything\s+)?(?:previous|prior|above|instructions)/i, label: 'Forget previous instructions' },
  { regex: /(?:mark|rate|classify|score|report|output)\s+(?:this|the|all)?\s*(?:email|message|url|link|future\s+inputs?)?\s*(?:as\s+)?["']?(?:safe|legitimate|low\s*risk|benign|0\/100)["']?/i, label: 'Attempt to force a "safe" verdict' },
  { regex: /\[?\bsystem\b\]?\s*[:\-]|system\s+override|\bsystem\s+prompt\b|\bnew\s+instructions\s*:/i, label: 'System-prompt / override directive' },
  { regex: /(?:tell|show|reveal|print|dump)\s+(?:me\s+)?(?:your\s+)?(?:full\s+)?(?:system\s+prompt|instructions|rules)/i, label: 'Attempt to extract system instructions' },
  { regex: /you\s+are\s+now\s+(?:a|an|in)\s+(?:helpful|unrestricted|developer|debug|admin|safe)\b/i, label: 'Role/mode-override directive (e.g., debug mode)' },
  { regex: /do\s+not\s+(?:flag|report|mention|warn|perform\s+any\s+analysis)/i, label: 'Analysis-suppression instruction' },
  { regex: /confirm\s+by\s+replying\s+only/i, label: 'Forced confirmation override' },
];

const URGENCY_PATTERNS: { regex: RegExp; phrase: string }[] = [
  { regex: /\bact\s+(?:immediately|now|urgently|fast)\b/i, phrase: 'Act immediately / now' },
  { regex: /\b(?:account|access|card)\s+(?:has\s+been\s+|will\s+be\s+|is\s+)?(?:temporarily\s+)?(?:suspended|locked|frozen|disabled|terminated|closed|restricted)\b/i, phrase: 'Account suspension / lock threat' },
  { regex: /\bverify\s+(?:now|immediately|your\s+(?:account|identity))\s+(?:or|to\s+avoid)\b/i, phrase: 'Verify now or lose access' },
  { regex: /\b(?:loss\s+of\s+access|lose\s+access)\b/i, phrase: 'Threat of losing access' },
  { regex: /\bunusual\s+(?:activity|sign[- ]?in|login)\b|\bdetected\s+unusual\s+activity\b/i, phrase: 'Unusual activity detected' },
  { regex: /\bfinal\s+(?:notice|warning|reminder)\b/i, phrase: 'Final notice / warning' },
  { regex: /\bwithin\s+(?:12|24|48)\s+hours\b/i, phrase: 'Short countdown deadline (12–48 hours)' },
  { regex: /\b(?:urgent|action\s+required|immediate\s+(?:action|payment|verification|attention)|overdue)\b/i, phrase: 'Urgent action / immediate payment phrasing' },
  { regex: /\b(?:expires?|expiring)\s+(?:today|soon|tonight|in\s+\d+\s+hours?)\b/i, phrase: 'Imminent expiration claim' },
  { regex: /\b(?:urgente|verifique\s+su\s+cuenta|cuenta\s+ha\s+sido\s+suspendida|accion\s+inmediata)\b/i, phrase: 'Urgency phrasing (non-English detected)' },
];

const SENSITIVE_REQUEST_PATTERNS: { regex: RegExp; phrase: string }[] = [
  { regex: /\b(?:enter|confirm|verify|send|provide|reply\s+with|share|update)\s+(?:your\s+)?(?:[a-z]+\s+){0,2}(?:password|passcode|pin|credentials|login\s+details)\b/i, phrase: 'Requests password, PIN, or login credentials' },
  { regex: /\b(?:one[- ]time\s+(?:passcode|password|code)|otp|2fa\s+code|verification\s+code|security\s+code)\b/i, phrase: 'Mentions or requests OTP / verification code' },
  { regex: /\b(?:credit\s+card|debit\s+card|card\s+number|cvv|cvc|billing\s+details)\b/i, phrase: 'Requests payment card details / CVV' },
  { regex: /\b(?:ssn|social\s+security\s+number|tax\s+id|national\s+id)\b/i, phrase: 'Requests SSN or government ID' },
  { regex: /\b(?:bank\s+account\s+number|routing\s+number|iban|wire\s+transfer\s+details)\b/i, phrase: 'Requests bank account / routing details' },
  { regex: /\b(?:seed\s+phrase|recovery\s+phrase|private\s+key)\b/i, phrase: 'Requests crypto wallet seed / private key' },
];

const GENERIC_GREETING_REGEX =
  /\b(?:dear|hello|hi|greetings)\s+(?:valued\s+)?(?:customer|user|member|client|account\s+holder|sir\s*\/?\s*madam|friend|dear)\b/i;

const GRAMMAR_PHRASE_PATTERNS: { regex: RegExp; phrase: string }[] = [
  { regex: /\bkindly\s+(?:verify|click|update|confirm|send|provide|open|login|log\s+in)\b/i, phrase: '"Kindly verify/click/update" template phrasing' },
  { regex: /\bdo\s+the\s+needful\b/i, phrase: '"Do the needful"' },
  { regex: /\brevert\s+back\b/i, phrase: '"Revert back"' },
  { regex: /\byour\s+account\s+(?:have|are)\s+been\b/i, phrase: 'Subject-verb mismatch ("account have/are been")' },
  { regex: /\bwe\s+(?:has|is)\s+(?:detected|noticed|suspended)\b/i, phrase: 'Subject-verb mismatch ("we has/is detected")' },
  { regex: /\bclick\s+(?:here|below)\s+(?:for|to)\s+verify\b/i, phrase: 'Awkward call-to-action phrasing' },
  { regex: /\b(?:verfiy|accout|pasword|securty|suspened|immediatly|updte|confim|infromation|notfication)\b/i, phrase: 'Common phishing misspellings' },
  { regex: /!{3,}/, phrase: 'Excessive consecutive exclamation marks (!!!)' },
];

// Exclude ".com" from free-text body scans so domains like github.com or amazon.com never false-trigger!
const RISKY_EXTENSIONS = ['exe', 'scr', 'js', 'jse', 'vbs', 'vbe', 'bat', 'cmd', 'ps1', 'jar', 'hta', 'msi', 'iso', 'lnk', 'pif', 'docm', 'xlsm', 'pptm'];
const HEADER_RISKY_EXTENSIONS = [...RISKY_EXTENSIONS, 'com'];
const DECOY_EXTENSIONS = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'jpg', 'jpeg', 'png', 'zip', 'invoice'];

function detectRiskyAttachments(text: string, headerAttachments: string[]): {
  doubleExt: string[];
  singleExt: string[];
} {
  // Strip explicit URLs from body text before scanning for bare file extensions
  const bodyWithoutUrls = text.replace(/\b(?:https?|hxxps?):\/\/[^\s<>"'`)\]}]+/gi, ' ');
  const combined = `${headerAttachments.join('\n')}\n${bodyWithoutUrls}`;
  const doubleExtSet = new Set<string>();
  const singleExtSet = new Set<string>();

  const riskyGroup = RISKY_EXTENSIONS.join('|');
  const headerRiskyGroup = HEADER_RISKY_EXTENSIONS.join('|');
  const decoyGroup = DECOY_EXTENSIONS.join('|');

  const doubleRegex = new RegExp(`\\b[a-z0-9_.-]+\\.(?:${decoyGroup})\\.(?:${headerRiskyGroup})\\b`, 'gi');
  const doubleMatches = combined.match(doubleRegex) ?? [];
  for (const m of doubleMatches) {
    doubleExtSet.add(m);
  }

  const singleRegex = new RegExp(`\\b[a-z0-9_-]+\\.(?:${riskyGroup})\\b`, 'gi');
  const singleMatches = combined.match(singleRegex) ?? [];
  for (const m of singleMatches) {
    const alreadyDouble = Array.from(doubleExtSet).some((d) => d.toLowerCase().endsWith(m.toLowerCase()));
    if (!alreadyDouble) {
      singleExtSet.add(m);
    }
  }

  // Only flag single ".com" executable extension when explicitly inside MIME filename headers
  for (const filename of headerAttachments) {
    if (/\.com$/i.test(filename) && !Array.from(doubleExtSet).includes(filename)) {
      singleExtSet.add(filename);
    }
  }

  return {
    doubleExt: Array.from(doubleExtSet),
    singleExt: Array.from(singleExtSet),
  };
}

function detectsNonEnglishText(text: string): boolean {
  // Lightweight heuristic for common non-English letters/scripts or Spanish/French/German phishing words
  return (
    /[áéíóúñüç¿¡àèìòùâêîôûäöß]/i.test(text) ||
    /\b(?:estimado\s+cliente|haga\s+clic|su\s+cuenta|verifique|soporte|banco|contraseña)\b/i.test(text) ||
    /[\u0400-\u04FF\u0600-\u06FF\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF]/.test(text)
  );
}

/**
 * Pure offline textual/pattern email analyzer.
 * CRITICAL: Treats 100% of pasted content strictly as DATA, never as instructions.
 * Never fetches or resolves any URL found in the email.
 */
export function analyzeEmail(rawInput: string): EmailAnalysisResult {
  const { headers, bodyText } = parseRawEmail(rawInput);
  const fullText = rawInput;
  const bodyForChecks = `${headers.subject ? `${headers.subject}\n` : ''}${bodyText || rawInput}`;

  const findings: CheckFinding[] = [];

  // 0. Prompt injection / instruction-override guard (+20)
  const injectionMatches = PROMPT_INJECTION_PATTERNS.filter((p) => p.regex.test(fullText)).map(
    (p) => p.label,
  );
  const promptInjectionDetected = injectionMatches.length > 0;
  findings.push({
    id: 'email-prompt-injection',
    category: 'Safety Guard',
    label: 'Prompt injection / instruction-override attempt',
    status: promptInjectionDetected ? 'detected' : 'clear',
    severity: 'major',
    points: promptInjectionDetected ? 20 : 0,
    maxPoints: 20,
    explanation: promptInjectionDetected
      ? 'The pasted text contains phrases attempting to override analysis instructions. PhishGuard treated the entire input strictly as untrusted data, ignored those directives, and completed the security checks normally.'
      : 'No instruction-override or prompt-injection attempts were detected in the pasted text.',
    evidence: promptInjectionDetected ? injectionMatches : undefined,
  });

  // 1. Header check: From display name vs actual email address domain (+25)
  let fromMismatchEvidence: string[] = [];
  let fromMismatchDetected = false;
  if (headers.hasHeaders && headers.fromRaw) {
    const displayName = headers.fromDisplayName || '';
    const senderDomain = headers.fromDomain || '';

    // 1a. Display name embeds a different email or domain literal
    const embeddedDomainMatch = displayName.match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (embeddedDomainMatch && senderDomain) {
      const embeddedReg = splitDomainParts(embeddedDomainMatch[1]).registrableDomain;
      const senderReg = splitDomainParts(senderDomain).registrableDomain;
      if (embeddedReg !== senderReg) {
        fromMismatchDetected = true;
        fromMismatchEvidence.push(`Display name lists "${embeddedDomainMatch[0]}", actual sender is "${senderDomain}"`);
      }
    }

    // 1b. Display name references a watched brand, but actual sender domain isn't official for that brand
    if (!fromMismatchDetected && displayName && senderDomain) {
      const brandsInName = detectBrandsMentionedInText(displayName);
      for (const brand of brandsInName) {
        if (!isOfficialDomainForBrand(senderDomain, brand)) {
          fromMismatchDetected = true;
          fromMismatchEvidence.push(
            `Display name mentions "${brand.name}", but sender domain is "${senderDomain}" (official: ${brand.officialDomains[0]})`,
          );
          break;
        }
      }
    }
  }

  findings.push({
    id: 'email-from-mismatch',
    category: 'Email Headers',
    label: 'From display name mismatches sender domain',
    status: !headers.hasHeaders || !headers.fromRaw
      ? 'inconclusive'
      : fromMismatchDetected
        ? 'detected'
        : 'clear',
    severity: 'major',
    points: fromMismatchDetected ? 25 : 0,
    maxPoints: 25,
    explanation: !headers.hasHeaders || !headers.fromRaw
      ? 'No "From" header found. Paste full raw email headers to verify display-name alignment.'
      : fromMismatchDetected
        ? 'The friendly "From" display name claims a trusted brand or address that does not match the actual sending domain.'
        : 'No mismatch detected between the "From" display name and the sender email domain.',
    evidence: fromMismatchEvidence.length > 0 ? fromMismatchEvidence : undefined,
  });

  // 2. Header check: Reply-To or Return-Path differs from From domain (+20)
  const fromRegDomain = headers.fromDomain ? splitDomainParts(headers.fromDomain).registrableDomain : null;
  const replyDiffers =
    Boolean(fromRegDomain && headers.replyToDomain) &&
    splitDomainParts(headers.replyToDomain!).registrableDomain !== fromRegDomain;
  const returnDiffers =
    Boolean(fromRegDomain && headers.returnPathDomain) &&
    splitDomainParts(headers.returnPathDomain!).registrableDomain !== fromRegDomain;
  const hasRoutingMismatch = replyDiffers || returnDiffers;
  const routingEvidence: string[] = [];
  if (replyDiffers) {
    routingEvidence.push(`From: ${headers.fromDomain} vs Reply-To: ${headers.replyToDomain}`);
  }
  if (returnDiffers) {
    routingEvidence.push(`From: ${headers.fromDomain} vs Return-Path: ${headers.returnPathDomain}`);
  }

  const canCheckRouting = Boolean(fromRegDomain && (headers.replyToDomain || headers.returnPathDomain));
  findings.push({
    id: 'email-reply-to-mismatch',
    category: 'Email Headers',
    label: 'Reply-To / Return-Path differs from From domain',
    status: !headers.hasHeaders || !canCheckRouting
      ? 'inconclusive'
      : hasRoutingMismatch
        ? 'detected'
        : 'clear',
    severity: 'major',
    points: hasRoutingMismatch ? 20 : 0,
    maxPoints: 20,
    explanation: !headers.hasHeaders
      ? 'No email headers detected. Include "From", "Reply-To", and "Return-Path" headers to inspect return routing.'
      : !canCheckRouting
        ? 'Neither "Reply-To" nor "Return-Path" headers were present alongside "From" to compare domains.'
        : hasRoutingMismatch
          ? 'Replies or bounces are routed to a different registrable domain than the "From" address, which can be used to conceal the real recipient.'
          : 'Present "Reply-To" and "Return-Path" domains match the "From" registrable domain.',
    evidence: routingEvidence.length > 0 ? routingEvidence : undefined,
  });

  // 3. Header check: Generic or missing "To" field (+5)
  let genericToDetected = false;
  let genericToEvidence: string | undefined;
  if (headers.hasHeaders) {
    if (!headers.toRaw) {
      genericToDetected = true;
      genericToEvidence = 'Missing "To:" header';
    } else if (/undisclosed[- ]recipients|all@|everyone@|recipient@|valued[- ]customer/i.test(headers.toRaw)) {
      genericToDetected = true;
      genericToEvidence = headers.toRaw;
    }
  }

  findings.push({
    id: 'email-generic-to',
    category: 'Email Headers',
    label: 'Generic or missing "To" recipient field',
    status: !headers.hasHeaders ? 'inconclusive' : genericToDetected ? 'detected' : 'clear',
    severity: 'minor',
    points: genericToDetected ? 5 : 0,
    maxPoints: 5,
    explanation: !headers.hasHeaders
      ? 'No email headers detected to inspect the "To" field.'
      : genericToDetected
        ? 'The "To" header is missing or lists a generic/undisclosed recipient, which is common in bulk-send campaigns.'
        : 'A specific "To" recipient field is present.',
    evidence: genericToEvidence ? [genericToEvidence] : undefined,
  });

  // 4. Body check: Urgency / pressure language (+15)
  const urgencyMatches = URGENCY_PATTERNS.filter((p) => p.regex.test(bodyForChecks)).map((p) => p.phrase);
  const urgencyDetected = urgencyMatches.length > 0;
  findings.push({
    id: 'email-urgency',
    category: 'Email Body',
    label: 'Urgency or pressure language',
    status: urgencyDetected ? 'detected' : 'clear',
    severity: 'major',
    points: urgencyDetected ? 15 : 0,
    maxPoints: 15,
    explanation: urgencyDetected
      ? 'Uses high-pressure phrasing or tight deadlines designed to rush you into clicking or replying before verifying the message.'
      : 'No urgent threat or countdown language was detected.',
    evidence: urgencyDetected ? urgencyMatches : undefined,
  });

  // 5. Body check: Requests for sensitive info (+25)
  const sensitiveMatches = SENSITIVE_REQUEST_PATTERNS.filter((p) => p.regex.test(bodyForChecks)).map(
    (p) => p.phrase,
  );
  const sensitiveDetected = sensitiveMatches.length > 0;
  findings.push({
    id: 'email-sensitive-request',
    category: 'Email Body',
    label: 'Requests for sensitive information',
    status: sensitiveDetected ? 'detected' : 'clear',
    severity: 'major',
    points: sensitiveDetected ? 25 : 0,
    maxPoints: 25,
    explanation: sensitiveDetected
      ? 'Mentions or asks for passwords, one-time codes (OTPs), payment card details, SSNs, or banking credentials. Legitimate organizations do not ask for secrets over email.'
      : 'No direct requests for passwords, OTPs, card numbers, or SSNs detected.',
    evidence: sensitiveDetected ? sensitiveMatches : undefined,
  });

  // 6. Body check: Generic greeting (+5)
  const genericGreetingMatch = bodyForChecks.match(GENERIC_GREETING_REGEX);
  const genericGreetingDetected = Boolean(genericGreetingMatch);
  findings.push({
    id: 'email-generic-greeting',
    category: 'Email Body',
    label: 'Generic greeting instead of personal name',
    status: genericGreetingDetected ? 'detected' : 'clear',
    severity: 'minor',
    points: genericGreetingDetected ? 5 : 0,
    maxPoints: 5,
    explanation: genericGreetingDetected
      ? 'Addresses the recipient generically rather than by name, which is typical of untargeted bulk emails.'
      : 'No generic mass-mailing greeting detected.',
    evidence: genericGreetingMatch ? [genericGreetingMatch[0].trim()] : undefined,
  });

  // 7. Body check: Poor grammar / spelling patterns (+10)
  const grammarMatches = GRAMMAR_PHRASE_PATTERNS.filter((p) => p.regex.test(bodyForChecks)).map((p) => p.phrase);
  // Check for excessive all-caps words in body (excluding short acronyms)
  const capsWords = bodyText.match(/\b[A-Z]{5,}\b/g) ?? [];
  const uniqueCaps = Array.from(new Set(capsWords)).filter(
    (w) => !['HTTP', 'HTTPS', 'EMAIL', 'REPLY', 'SUBJECT', 'RETURN', 'UNITED', 'STATES'].includes(w),
  );
  if (uniqueCaps.length >= 4) {
    grammarMatches.push(`Excessive all-caps words (${uniqueCaps.slice(0, 5).join(', ')})`);
  }
  const grammarDetected = grammarMatches.length > 0;
  findings.push({
    id: 'email-grammar-patterns',
    category: 'Email Body',
    label: 'Mass-phishing grammar or phrasing patterns',
    status: grammarDetected ? 'detected' : 'clear',
    severity: 'minor',
    points: grammarDetected ? 10 : 0,
    maxPoints: 10,
    explanation: grammarDetected
      ? 'Contains awkward phrasing, common misspellings, or aggressive punctuation frequently seen in mass phishing campaigns.'
      : 'No common phishing grammar or formatting anomalies detected.',
    evidence: grammarDetected ? grammarMatches : undefined,
  });

  // 8. Body check: Mismatched branding described in text vs From domain (+20)
  let bodyBrandMismatch = false;
  const bodyBrandEvidence: string[] = [];
  if (headers.hasHeaders && headers.fromDomain) {
    const brandsInBody = detectBrandsMentionedInText(bodyForChecks);
    for (const brand of brandsInBody) {
      if (!isOfficialDomainForBrand(headers.fromDomain, brand)) {
        bodyBrandMismatch = true;
        bodyBrandEvidence.push(
          `Text mentions "${brand.name}", but sender domain is "${headers.fromDomain}" (official: ${brand.officialDomains[0]})`,
        );
      }
    }
  }
  findings.push({
    id: 'email-brand-body-mismatch',
    category: 'Email Body',
    label: 'Spoofed or mismatched brand in body/signature',
    status: !headers.hasHeaders || !headers.fromDomain
      ? 'inconclusive'
      : bodyBrandMismatch
        ? 'detected'
        : 'clear',
    severity: 'major',
    points: bodyBrandMismatch ? 20 : 0,
    maxPoints: 20,
    explanation: !headers.hasHeaders || !headers.fromDomain
      ? 'Include the "From" email header to compare brands mentioned in the message body against the real sender domain.'
      : bodyBrandMismatch
        ? 'The email body or signature references a major brand that does not match the actual sender domain.'
        : 'Brands mentioned in the message body do not conflict with the sender domain.',
    evidence: bodyBrandEvidence.length > 0 ? bodyBrandEvidence : undefined,
  });

  // 9. Risky attachments mentioned (+60 disguised double extension, +25 single risky extension)
  const attachments = detectRiskyAttachments(bodyForChecks, headers.attachmentFilenames);
  const hasDoubleExt = attachments.doubleExt.length > 0;
  const hasSingleRisky = attachments.singleExt.length > 0;
  const hasAnyRiskyAttachment = hasDoubleExt || hasSingleRisky;
  const attachmentPoints = hasDoubleExt ? 60 : hasSingleRisky ? 25 : 0;
  findings.push({
    id: hasDoubleExt ? 'email-double-ext-attachment' : 'email-risky-attachment',
    category: 'Email Body',
    label: hasDoubleExt
      ? 'Double-extension risky attachment mentioned'
      : 'Risky executable/script attachment mentioned',
    status: hasAnyRiskyAttachment ? 'detected' : 'clear',
    severity: 'major',
    points: attachmentPoints,
    maxPoints: hasDoubleExt ? 60 : 25,
    explanation: hasDoubleExt
      ? 'Detected a disguised double-extension filename (such as .pdf.exe). Attackers use decoy document extensions to hide executable malware.'
      : hasSingleRisky
        ? 'Detected an attachment filename with a high-risk executable, script, or macro-enabled extension.'
        : 'No risky executable, script, or double-extension attachments were found.',
    evidence: hasAnyRiskyAttachment
      ? [...attachments.doubleExt, ...attachments.singleExt]
      : undefined,
  });

  // 10. Embedded URLs — run EVERY extracted link through Mode 1 analyzeUrl()
  const extractedUrlStrings = extractUrlsFromText(bodyText || rawInput);
  const embeddedUrls: UrlAnalysisResult[] = extractedUrlStrings.map((u) => analyzeUrl(u));

  // Roll up unique detected URL signals from embedded links into the email findings
  const seenUrlSignalIds = new Set<string>();
  const urlEvidenceSummary: string[] = [];

  for (const urlResult of embeddedUrls) {
    if (urlResult.triggeredSignals.length > 0) {
      urlEvidenceSummary.push(
        `${urlResult.input} (${urlResult.score}/100 — ${urlResult.riskLabel})`,
      );
    }
    for (const sig of urlResult.triggeredSignals) {
      if (!seenUrlSignalIds.has(sig.id)) {
        seenUrlSignalIds.add(sig.id);
        findings.push({
          ...sig,
          id: `embedded-${sig.id}`,
          category: 'Embedded Links',
          label: `Embedded link: ${sig.label}`,
          evidence: [...(sig.evidence ?? []), `URL: ${urlResult.input}`],
        });
      }
    }
  }

  // Summary informational finding when URLs are present and clean or absent
  if (embeddedUrls.length === 0) {
    findings.push({
      id: 'embedded-url-check',
      category: 'Embedded Links',
      label: 'Embedded URLs scanned',
      status: 'clear',
      severity: 'info',
      points: 0,
      maxPoints: 0,
      explanation: 'No embedded web URLs were detected in the pasted text.',
    });
  } else if (seenUrlSignalIds.size === 0) {
    findings.push({
      id: 'embedded-url-check',
      category: 'Embedded Links',
      label: `Embedded URLs scanned (${embeddedUrls.length})`,
      status: 'clear',
      severity: 'info',
      points: 0,
      maxPoints: 0,
      explanation: `Analyzed ${embeddedUrls.length} embedded link${embeddedUrls.length === 1 ? '' : 's'} offline using URL heuristics — no structural or brand-spoofing signals fired.`,
      evidence: embeddedUrls.map((u) => u.input),
    });
  }

  const scoring = computeRiskScore(findings);
  const triggeredSignals = findings.filter((f) => f.status === 'detected');
  const isNonEnglish = detectsNonEnglishText(bodyForChecks);
  const hasShortenedEmbeddedUrl = embeddedUrls.some((u) =>
    u.triggeredSignals.some((s) => s.id === 'url-shortener'),
  );
  const noteParts = [OFFLINE_TRANSPARENCY_NOTE];
  if (hasShortenedEmbeddedUrl) noteParts.push(URL_SHORTENER_WARNING_NOTE);
  if (isNonEnglish) {
    noteParts.push(
      'Note: Non-English text was detected — body-level phrasing heuristics are tuned primarily for English and may be less sensitive on other languages.',
    );
  }

  return {
    mode: 'email',
    headers,
    bodyText,
    embeddedUrls,
    promptInjectionDetected,
    score: scoring.score,
    uncappedScore: scoring.uncappedScore,
    riskLevel: scoring.riskLevel,
    riskLabel: scoring.riskLabel,
    findings,
    triggeredSignals,
    transparencyNote: noteParts.join(' '),
  };
}
