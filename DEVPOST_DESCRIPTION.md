# SentinelEye — AI Visual Security Inspector

## Inspiration

Every day, millions of users interact with websites that have critical security vulnerabilities hiding in plain sight — missing security headers, login forms without rate limiting, exposed server versions, and cookies without proper flags. Traditional security scanners rely on parsing HTML and running code analysis, but they miss what users actually *see*. We asked: **what if an AI could look at a website the same way a human security expert does — visually — and spot the red flags?**

The rise of multimodal AI models like Gemini made this possible. By combining browser automation with AI vision, SentinelEye performs security audits the way a human pen-tester would: by navigating the site, observing what's on screen, and analyzing the full context — visual elements, HTTP headers, and cookie configurations together.

## What it does

SentinelEye is an AI-powered visual security inspector that scans websites for vulnerabilities using a see-first approach:

1. **Automated Navigation** — Enter any URL and SentinelEye's browser agent crawls the site, discovering pages and capturing full-page screenshots
2. **AI Vision Analysis** — Each screenshot is sent to Gemini's multimodal vision API along with HTTP response headers and cookie data for comprehensive security analysis
3. **10-Category Security Audit** — The AI inspects for: form security, HTTPS issues, error exposure, missing security headers, cookie misconfigurations, input validation gaps, information disclosure, authentication weaknesses, SSL/TLS problems, and UI security risks
4. **Risk-Scored Report** — Findings are aggregated into a structured report with severity ratings (Critical/High/Medium/Low/Info) and an overall risk score from 0-10
5. **Actionable Recommendations** — Every finding includes evidence of what was detected and specific remediation steps

Unlike traditional scanners, SentinelEye can detect *visual* security issues — phishing indicators, misleading UI patterns, missing CAPTCHA on login forms, and absence of 2FA options — things that only a visual inspection can catch.

## How we built it

**Architecture:**
- **FastAPI** backend serving both the API and the single-page frontend
- **Playwright** for headless browser automation — navigates target sites, captures full-page screenshots, and collects response metadata
- **Google Gemini Vision API** (google-genai SDK) for multimodal security analysis — sends screenshots as images alongside structured metadata
- **Three-agent pipeline**: Navigator Agent (crawl + screenshot) -> Analyzer Agent (Gemini vision) -> Reporter Agent (risk scoring + report generation)

**Technical highlights:**
- Asynchronous scan pipeline with real-time progress updates via polling
- Smart same-domain link discovery for multi-page crawling
- Weighted risk scoring algorithm (Critical=10, High=7, Medium=4, Low=1.5, Info=0.5)
- Carefully crafted security analysis prompt covering 10 vulnerability categories
- Safe DOM-based report rendering (no innerHTML) — we practice what we preach
- Docker-ready deployment with Playwright dependencies pre-installed

## Challenges we ran into

- **Playwright in production** — Getting Chromium to run reliably in Docker required careful dependency management. The browser needs specific system libraries (libnss3, libgbm1, etc.) that aren't in slim Python images
- **Gemini response parsing** — The AI sometimes wraps JSON in markdown code fences or returns slightly malformed structures. We built robust parsing with fallback handling
- **Rate limiting** — Gemini API rate limits during development meant we needed graceful error handling that still produces useful partial reports
- **Screenshot quality** — Full-page screenshots of complex sites can be very large. We had to balance image quality with API token limits
- **Prompt engineering** — Getting Gemini to consistently return structured JSON with accurate security assessments required extensive prompt iteration

## Accomplishments that we're proud of

- **Novel approach** — Visual-first security scanning is an underexplored technique. SentinelEye demonstrates that multimodal AI can effectively identify security vulnerabilities by looking at websites the way users do
- **Production-ready pipeline** — The three-agent architecture (navigate -> analyze -> report) is clean, extensible, and handles errors gracefully at every stage
- **Real findings** — In testing against real websites, SentinelEye consistently identifies legitimate security issues like missing CSP headers, insecure cookies, and authentication weaknesses
- **Secure by design** — The frontend uses safe DOM-based rendering (no innerHTML/XSS risk), and the backend properly validates all inputs with Pydantic models

## What we learned

- **Multimodal AI for security** — Gemini's vision capabilities are remarkably good at understanding web page context. It can identify form fields, read header information, spot version numbers, and assess overall security posture from a single screenshot
- **Prompt engineering matters** — The difference between a vague "analyze this for security" prompt and our structured 10-category prompt is dramatic in terms of finding quality and consistency
- **Browser automation at scale** — Playwright's async API makes concurrent page captures efficient, but managing browser lifecycle in serverless/container environments requires careful resource management
- **AI + traditional analysis** — The best results come from combining visual analysis (what users see) with metadata analysis (headers, cookies, SSL) — neither alone gives the full picture

## What's next for SentinelEye

- **Real-time streaming** — Replace polling with WebSocket-based real-time scan updates
- **Annotated screenshots** — Overlay visual annotations on screenshots highlighting exactly where vulnerabilities were found
- **Comparative scanning** — Scan a site periodically and highlight security changes over time
- **CI/CD integration** — GitHub Action that runs SentinelEye against staging deployments before production releases
- **Custom rulesets** — Let security teams define their own vulnerability categories and severity thresholds
- **PDF report export** — Generate downloadable PDF security audit reports for compliance documentation
- **Multi-model support** — Compare findings across different AI models (Gemini, GPT-4V, Claude) for higher confidence results
