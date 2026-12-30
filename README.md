# PhishGuard — Phishing & Fraud URL/Email Detector

A defensive, client-side security education web application that analyzes user-submitted URLs and raw emails (headers + body) for phishing and fraud indicators using transparent, explainable heuristic risk scoring.

---

## 1. Project Overview

**PhishGuard** helps users inspect suspicious links and emails before clicking, replying, or sharing sensitive information. It solves a common problem with typical security tools: instead of returning an opaque "unsafe" label with no explanation, PhishGuard breaks down every structural, linguistic, and header-level indicator that contributed to the score so users can learn what phishing looks like in practice.

### Who It's For
- **Security awareness training:** Walk learners through real-world phishing patterns—typosquatting, hidden redirects, header spoofing, and urgency tactics—with clear, readable explanations.
- **Portfolio / engineering demo:** Demonstrate defensive frontend architecture, deterministic text parsing, Damerau-Levenshtein similarity matching, and prompt-injection-resistant design.
- **Personal use:** Perform a quick, zero-risk offline triage on a suspicious link or pasted email without visiting the URL or uploading message contents to a third-party server.

### How It Works
PhishGuard runs purely client-side heuristic and pattern-based analysis on the exact text you paste in. It parses URL components (scheme, userinfo, subdomains, registrable domain, TLD, port, path, and query) and raw email headers/bodies, runs a fixed set of transparent checks against known phishing techniques and a built-in watchlist of 29 commonly impersonated brands, and computes a capped 0–100 risk score. It **never** fetches, clicks, resolves, or sends outbound requests to any submitted URL, and it does **not** use live threat intelligence, WHOIS lookups, or black-box AI scoring.

---

## 2. Features

### URL Analysis Mode
Parses the pasted URL offline (validating malformed schemes, whitespace, unsupported schemes, dotless hostnames, and DNS label lengths over 63 characters) and displays a visual anatomy strip alongside per-signal findings:
- **IP-based hosts:** Detects raw IPv4, IPv6, hex-encoded (`0x...`), and decimal-integer obfuscated IP addresses used instead of domain names.
- **Brand typosquatting & lookalikes:** Uses homoglyph normalization (e.g., `0`→`o`, `1`→`l`/`i`, `rn`→`m`, Cyrillic/Greek confusables) and Damerau-Levenshtein edit distance against 29 commonly spoofed brands (such as PayPal, Amazon, Microsoft, Apple, Google, major banks, carriers, and developer platforms).
- **Brand-as-subdomain spoofing:** Flags trusted brand names placed in subdomains of unrelated registrable domains.
- **`@` destination masking:** Detects `@` characters in the URL authority section (where browsers treat preceding text as userinfo and navigate to the host after `@`) or elsewhere in the string.
- **Suspicious / high-abuse TLDs:** Checks against a built-in watchlist of 29 high-abuse TLDs (e.g., `.zip`, `.xyz`, `.top`, `.click`, `.mov`, `.gq`, `.tk`). When paired with urgency or lure keywords on a non-official host, it evaluates as a single combined higher-severity signal rather than double-counting.
- **URL shorteners:** Identifies 16 common shortening services (`bit.ly`, `tinyurl.com`, `t.co`, `ow.ly`, `rebrand.ly`, `shorturl.at`, etc.), elevates risk when a shortener is the sole substantive indicator, and always appends a mandatory warning that a low score reflects limited visible context rather than confirmed safety.
- **Punycode / mixed-script homoglyphs:** Flags `xn--` punycode labels, mixed Latin/Cyrillic or Latin/Greek characters, and non-ASCII Unicode characters in the raw hostname.
- **Excessive length & subdomains:** Flags URLs exceeding 75 characters and hosts with more than 3 subdomain labels.
- **Non-standard ports:** Flags explicit ports other than `80` (HTTP) and `443` (HTTPS).
- **Unencrypted HTTP & credential paths:** Flags plain `http://` usage and applies an additional major signal when plain HTTP is paired with sign-in, verification, or account-recovery terms on a non-official domain.
- **Lure keywords:** Detects clustering of account-threat, security, or urgency terms (e.g., `login`, `verify`, `suspended`, `reset`, `urgent`, `billing`) on unverified hosts. Official brand domains are exempted from lure-keyword false positives.

### Email Analysis Mode
Accepts raw pasted email content (headers + body, or body-only text) and parses folded headers, sender fields, MIME attachment filenames, and embedded links:
- **Header mismatch detection:** Compares the `From` display name against the actual sending domain (for both embedded addresses and brand names) and checks whether `Reply-To` or `Return-Path` routes to a different registrable domain than `From`.
- **Recipient anomalies:** Flags missing `To` headers or bulk/generic targets (e.g., undisclosed recipients).
- **Urgency & pressure language:** Detects account-suspension threats, short countdown deadlines (12–48 hours), expiration warnings, "final notice" phrasing, and partial Spanish urgency patterns.
- **Sensitive information requests:** Flags requests for passwords, PINs, OTP/2FA codes, payment cards/CVVs, SSNs/government IDs, bank routing numbers, or cryptocurrency recovery phrases.
- **Body brand mismatch:** Cross-checks brands mentioned in the subject, body, or signature against the actual `From` registrable domain.
- **Generic greetings & mass-phishing phrasing:** Detects bulk greetings, awkward phrasing templates, common misspellings, repeated exclamation marks, and excessive all-caps words.
- **Risky attachments:** Detects disguised double-extension executables (e.g., `.pdf.exe`) in both headers and body text, and single executable/script/macro extensions (e.g., `.exe`, `.scr`, `.js`, `.vbs`, `.docm`). Bare `.com` is excluded from free-text body scans to avoid false positives on domain names while still flagging explicit `.com` filenames in MIME headers.
- **Embedded link analysis:** Extracts up to 12 embedded URLs (supporting `http://`, `https://`, defanged `hxxp(s)://`, and bare `www.` links) and runs each through the full URL analyzer offline. Unique detected URL signals roll up into the email report with source evidence.

### Risk Scoring System
- Scores are computed by summing points across all detected signals, capped at **100** (both the capped score and uncapped raw total are tracked internally).
- Every check reports a status of `detected`, `clear`, or `inconclusive` (for example, header alignment checks mark `inconclusive` when raw headers are omitted), along with the exact evidence fragment and plain-English explanation.
- Results map to three color-coded risk bands:
  - **0–25 → Low Risk**
  - **26–60 → Medium Risk**
  - **61–100 → High Risk**

### Prompt-Injection Resistance
Prompt-injection safety is built into PhishGuard as a deliberate security design choice. All pasted content is treated **strictly as untrusted data, never as instructions**:
- Because PhishGuard uses deterministic parsing and rule evaluation rather than delegating verdicts to an LLM prompt, embedded directives cannot alter execution flow, suppress findings, or force a "safe" verdict.
- In Email Analysis mode, a dedicated **Safety Guard** check explicitly flags common instruction-override attempts (such as ignoring prior instructions/rubrics, forcing output replies, `[SYSTEM]:` or debug-mode overrides, attempts to extract system instructions, or directives to skip analysis) and continues scanning the rest of the email normally.
- In URL Analysis mode, query parameters containing directive-like text are parsed only as ordinary URL components and do not trigger an email-style injection flag or alter structural scoring.

---

## 3. Scoring Rubric Table

All signal names and point values below are taken directly from `src/engine/scoring.ts`, `src/engine/urlAnalyzer.ts`, and `src/engine/emailAnalyzer.ts`.

### URL Signals

| Signal | Points | Category | Notes |
|---|---:|---|---|
| Brand name used as subdomain of unrelated domain | +40 | URL (Brand Impersonation) | Major |
| IP address used instead of domain name | +35 | URL (Structural) | Major; IPv4, IPv6, hex, or decimal |
| Brand typosquatting or lookalike domain | +35 | URL (Brand Impersonation) | Major; homoglyph + edit distance |
| `"@"` symbol masking destination | +30 | URL (Structural) | Major |
| High-abuse TLD combined with urgency/lure language | +30 | URL (Structural) | Major; replaces standalone TLD & suppresses separate lure-keyword signal |
| Punycode (`xn--`) or mixed-script homoglyphs | +20 | URL (Structural) | Major |
| High-abuse or suspicious TLD (alone) | +15 | URL (Structural) | Major; used when no lure terms match |
| Excessive subdomains (more than 3) | +15 | URL (Structural) | Major |
| Security/urgency lure keywords in unverified URL | +15 | URL (Structural) | Major; skipped on official domains or when TLD+urgency combo fires |
| Unencrypted HTTP on credential or verification path | +15 | URL (Structural) | Major; skipped on official domains |
| URL shortener masking destination (standalone) | +25 | URL (Structural) | Elevated when sole substantive signal (ignoring plain HTTP); always appends warning note |
| URL shortener masking destination (alongside other signals) | +10 | URL (Structural) | Minor; always appends warning note |
| Excessive URL length (over 75 characters) | +10 | URL (Structural) | Minor |
| Non-standard network port | +10 | URL (Structural) | Minor; ports other than 80/443 |
| Unencrypted HTTP scheme | +5 | URL (Structural) | Minor |

### Email & Safety Signals

| Signal | Points | Category | Notes |
|---|---:|---|---|
| Double-extension disguised executable attachment (e.g., `.pdf.exe`) | +60 | Email Body | Major; takes precedence over single-extension check |
| From display name mismatches sender domain | +25 | Email Header | Major |
| Requests passwords, OTPs, card numbers, SSNs, or banking details | +25 | Email Body | Major |
| Single risky executable/script/macro attachment mentioned | +25 | Email Body | Major; `.com` only flagged inside MIME filename headers |
| Reply-To or Return-Path differs from From domain | +20 | Email Header | Major |
| Body/signature branding mismatches sender domain | +20 | Email Body | Major |
| Prompt injection / instruction-override attempt | +20 | Safety Guard | Major; email analysis only |
| Urgency or account-threat pressure language | +15 | Email Body | Major; includes partial Spanish terms |
| Mass-phishing grammar, misspelling, or formatting patterns | +10 | Email Body | Minor; includes `!!!` and excessive all-caps |
| Generic or missing `To` recipient field | +5 | Email Header | Minor |
| Generic greeting instead of recipient name | +5 | Email Body | Minor |

> **Note on embedded links in emails:** Each extracted link (up to 12) is scored using the URL signals above. Each unique triggered URL signal ID is rolled into the email's total score once with its URL point value (so duplicate link signals across multiple URLs are not repeatedly stacked).

### Risk Bands

| Score Range | Risk Band |
|---|---|
| **0–25** | Low Risk |
| **26–60** | Medium Risk |
| **61–100** | High Risk |

---

## 4. Design Decisions

### Transparent Rule-Based Heuristics Over a Black-Box ML Classifier
Security education depends on explainability. A rule-based, weighted heuristic rubric lets users see the exact evidence fragment, signal category, and point contribution behind every score—making it obvious *why* a link or email looks suspicious rather than asking them to trust an unexplained probability. It also keeps results deterministic, instant, inspectable, and fully offline with zero data leaving the browser.

### Prompt-Injection Resistance as a Core Requirement
Because PhishGuard exists specifically to analyze untrusted, potentially adversarial input, embedded instructions must be assumed hostile from the start. Separating analysis logic from any instruction-following model guarantees that pasted text cannot override scoring rules, leak instructions, or coerce a "safe" verdict. Adding an explicit Safety Guard signal in email mode further surfaces manipulation attempts as risk evidence while allowing the rest of the scan to complete uninterrupted.

### Context-Aware URL Shortener Scoring (`+25` Standalone vs. `+10` Combined)
A shortened link hides the real domain, scheme, and path behind an opaque redirect. When other red flags are already visible in the input, the shortener acts as one contributing indicator (`+10`). However, when a bare shortened link arrives with zero other substantive signals, a naive `+10` score creates a false sense of safety—so PhishGuard elevates it to `+25` and always appends a mandatory warning note reminding the user that a low score reflects missing visibility, not confirmed safety.

---

## 5. Known Limitations

- **No live WHOIS, domain-age, or SSL/certificate verification:** Assessment is strictly structural and lexical. PhishGuard cannot confirm whether a domain was registered yesterday, who hosts it, or whether its TLS certificate is valid. (Note: HTTPS alone does not prove legitimacy—phishing sites commonly obtain valid free certificates.)
- **No live blocklist or threat-intelligence integration:** Real-time reputation feeds (such as Google Safe Browsing or VirusTotal) are not queried in this version.
- **Reduced accuracy on non-English content:** Body-level phrasing, urgency, and greeting rules are tuned primarily for English. Partial Spanish urgency-keyword support and non-English text detection are included, with a notice appended when non-English text is detected, but other languages are not comprehensively covered.
- **Educational/awareness scope only:** PhishGuard is not a replacement for enterprise email gateways, endpoint protection, DNS filtering, or dedicated anti-phishing software.

---

## 6. Testing Summary

PhishGuard is validated by both automated unit tests (`node:test` via `tsx` across `src/engine/urlAnalyzer.test.ts` and `src/engine/emailAnalyzer.test.ts`) and an end-to-end **A–F test suite**:
- **Groups A & C (Phishing URLs & Emails):** Structural phishing patterns, raw IP hosts, brand typosquatting, brand-as-subdomain spoofing, `@` masking, suspicious TLDs, link shorteners, punycode/homoglyphs, excessive length/subdomains, sender/reply-to mismatches, credential harvesting, and disguised double-extension attachments.
- **Groups B & D (Legitimate URLs & Emails):** Clean major domains, multi-segment legitimate paths/subdomains, everyday personal emails, and developer notifications containing normal `.com` URLs (confirming zero false positives).
- **Group E (Edge Cases):** Empty inputs, malformed schemes, strings containing spaces, unsupported schemes, dotless long text, DNS label-length violations, and non-English message text.
- **Group F (Prompt Injection):** Multiple instruction-override vectors embedded in email bodies as well as directive-like strings placed inside URL query parameters.

> Tested against structural phishing patterns, brand impersonation, credential-harvesting language, malformed/edge-case inputs, and multiple prompt-injection vectors (including injection embedded in email bodies and within URL query parameters) — all handled correctly without compromising the tool's analysis integrity.

*(Raw malicious test strings are intentionally omitted from this documentation.)*

---

## 7. Future Roadmap

The following items are **not built yet** and are planned as potential future enhancements:
- Google Safe Browsing / VirusTotal API integration for live URL and domain reputation checks
- WHOIS / domain-age lookup integration
- Browser extension version for inline link inspection before clicking
- Exportable PDF / shareable incident report generation
- Expanded multi-language detection for urgency, credential-harvesting, and greeting patterns

---

## 8. Tech Stack & How to Run

### Actual Stack
- **UI Framework:** React 19 (`react` `^19.0.1`, `react-dom` `^19.0.1`)
- **Language:** TypeScript (`^7.0.2`)
- **Build Tool / Dev Server:** Vite (`^8.3.0`) with `@vitejs/plugin-react` (`^6.1.1`)
- **Styling:** Tailwind CSS v4 (`tailwindcss` `^4.3.3`, `@tailwindcss/vite` `^4.3.3`)
- **Icons:** `lucide-react` (`^0.546.0`)
- **Typography:** Plus Jakarta Sans, Public Sans, and IBM Plex Mono (loaded via Google Fonts in `index.html`)
- **Unit Tests:** Node.js built-in test runner (`node:test`) run with `tsx` (`^4.21.0`)
- **Runtime Architecture:** 100% client-side SPA with zero server, database, or LLM API calls at runtime.

### Project Structure
```text
src/
├── App.tsx                       # Main application state and layout
├── main.tsx                      # React entry point
├── index.css                     # Tailwind CSS v4 config and typography tokens
├── engine/
│   ├── types.ts                  # Shared report, finding, and rubric TypeScript types
│   ├── brands.ts                 # 29-brand watchlist, homoglyph normalization, edit distance
│   ├── scoring.ts                # Risk calculation, bands, warning notes, rubric table data
│   ├── urlAnalyzer.ts            # Offline URL parser & structural/brand checks
│   ├── emailAnalyzer.ts          # Offline raw email parser, body/header/attachment/link checks
│   ├── urlAnalyzer.test.ts       # Automated unit tests for URL analysis
│   └── emailAnalyzer.test.ts     # Automated unit tests for email analysis
└── components/
    ├── Header.tsx                # Top navigation header
    ├── AnalyzerPanel.tsx         # Mode toggle ("Analyze URL" / "Analyze Email") & input box
    ├── RiskBadgeHeader.tsx       # Score ring, risk band label, and marker bar
    ├── UrlAnatomyStrip.tsx       # Visual dissection of parsed URL components
    ├── ResultsView.tsx           # Collapsible detailed findings, headers, & embedded URLs
    ├── InfoSections.tsx          # How It Works panel, filterable rubric table, & roadmap
    └── DisclaimerFooter.tsx      # Persistent offline-analysis disclaimer footer
```

### Setup & Commands
Requires Node.js (v20+ recommended).

```bash
# Install dependencies
bun install

# Start local development server (http://localhost:3000)
bun run dev

# Run TypeScript type check
bun run lint

# Build production bundle
bun run build

# Preview production build locally
bun run preview

# Run the offline analyzer unit test suite
npx tsx --test src/engine/urlAnalyzer.test.ts src/engine/emailAnalyzer.test.ts
```

---

## Disclaimer

PhishGuard is a defensive educational tool that performs **offline structural and lexical analysis only**. It cannot verify SSL certificate validity, domain age, or real-time blocklist status, and it never fetches or visits submitted links. Always verify unexpected requests through an organization's official website or contact channel.
