# SentinelEye — AI Visual Security Inspector

## Hackathon: Gemini Live Agent Challenge ($80K prizes)
## Category: UI Navigator
## Deadline: March 16, 2026

## What to Build
An AI agent that visually navigates web applications, takes screenshots, and uses Gemini multimodal vision to identify security vulnerabilities — NO DOM parsing or API access needed.

## How It Works
1. User provides a target URL via web UI
2. Agent uses Playwright to navigate the site and take screenshots
3. Each screenshot is sent to Gemini multimodal for security analysis
4. Agent identifies: missing HTTPS, weak forms, exposed errors, cookie issues, missing headers, phishing indicators
5. Generates a visual security report with annotated findings

## Tech Stack (MANDATORY per hackathon rules)
- **Gemini API** (google-genai SDK) — multimodal vision analysis
- **Google ADK** (Agent Development Kit) — agent orchestration
- **Google Cloud Run** — backend deployment
- **Google Cloud Storage** — report storage
- **Playwright** — browser automation for screenshots
- **FastAPI** — backend API
- **React or simple HTML** — frontend

## Architecture
```
[User] → [FastAPI Backend on Cloud Run]
              ↓
     [Playwright Browser]
              ↓
     [Screenshots] → [Gemini Vision API]
              ↓
     [Security Analysis Results]
              ↓
     [Report Generator] → [Cloud Storage]
              ↓
     [Visual Report to User]
```

## Directory Structure
```
sentinel-eye/
├── backend/
│   ├── main.py              # FastAPI app
│   ├── agents/
│   │   ├── navigator.py     # Playwright navigation agent
│   │   ├── analyzer.py      # Gemini vision security analyzer
│   │   └── reporter.py      # Report generator
│   ├── models/
│   │   └── schemas.py       # Pydantic models
│   └── requirements.txt
├── frontend/
│   └── index.html           # Simple web UI
├── Dockerfile
├── cloudbuild.yaml
├── README.md
└── architecture.png
```

## Security Checks the Agent Should Perform
1. **Visual form analysis**: Login forms without CAPTCHA, password fields without strength indicators
2. **HTTPS verification**: Mixed content, insecure connections
3. **Error page analysis**: Stack traces, debug info exposure
4. **Header analysis**: Missing CSP, X-Frame-Options (via response headers)
5. **Cookie analysis**: Missing Secure/HttpOnly flags
6. **Input validation**: Forms without client-side validation
7. **Information disclosure**: Version numbers, server info in footers
8. **Authentication checks**: No rate limiting indicators, no 2FA option visible
9. **SSL certificate**: Expiry, weak algorithms
10. **Accessibility as security**: WCAG violations that indicate poor security practices

## Key Requirements
- Must use Gemini model (gemini-2.5-pro or gemini-2.0-flash)
- Must use Google GenAI SDK or ADK
- Must deploy on Google Cloud
- Must have public GitHub repo with setup instructions
- Must have demo video
- Must have architecture diagram

## Environment Variables Needed
- GOOGLE_API_KEY or GOOGLE_APPLICATION_CREDENTIALS
- GCP_PROJECT_ID
- GCS_BUCKET_NAME
