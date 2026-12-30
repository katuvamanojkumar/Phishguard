export type AnalysisMode = 'url' | 'email';

export type RiskLevel = 'low' | 'medium' | 'high';

export type SignalSeverity = 'major' | 'minor' | 'info';

export type CheckStatus = 'detected' | 'clear' | 'inconclusive';

export interface CheckFinding {
  id: string;
  category:
    | 'Structural'
    | 'Brand Impersonation'
    | 'Email Headers'
    | 'Email Body'
    | 'Embedded Links'
    | 'Safety Guard';
  label: string;
  status: CheckStatus;
  severity: SignalSeverity;
  points: number;
  maxPoints: number;
  explanation: string;
  evidence?: string[];
}

export interface UrlAnatomy {
  raw: string;
  scheme: string | null;
  userinfo: string | null;
  subdomains: string[];
  registrableDomain: string;
  tld: string | null;
  port: string | null;
  path: string;
  query: string;
  isIpHost: boolean;
  isPunycode: boolean;
  length: number;
}

export interface UrlAnalysisResult {
  mode: 'url';
  input: string;
  normalizedUrl: string;
  anatomy: UrlAnatomy | null;
  parseError: string | null;
  score: number;
  uncappedScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  findings: CheckFinding[];
  triggeredSignals: CheckFinding[];
  transparencyNote: string;
}

export interface ParsedEmailHeaders {
  hasHeaders: boolean;
  fromRaw: string | null;
  fromDisplayName: string | null;
  fromAddress: string | null;
  fromDomain: string | null;
  replyToRaw: string | null;
  replyToDomain: string | null;
  returnPathRaw: string | null;
  returnPathDomain: string | null;
  toRaw: string | null;
  subject: string | null;
  attachmentFilenames: string[];
}

export interface EmailAnalysisResult {
  mode: 'email';
  headers: ParsedEmailHeaders;
  bodyText: string;
  embeddedUrls: UrlAnalysisResult[];
  promptInjectionDetected: boolean;
  score: number;
  uncappedScore: number;
  riskLevel: RiskLevel;
  riskLabel: string;
  findings: CheckFinding[];
  triggeredSignals: CheckFinding[];
  transparencyNote: string;
}

export type AnalysisReport = UrlAnalysisResult | EmailAnalysisResult;

export interface RubricEntry {
  id: string;
  signal: string;
  scope: 'URL' | 'Email Header' | 'Email Body' | 'Safety';
  severity: 'Major' | 'Minor';
  points: number;
  rationale: string;
}
