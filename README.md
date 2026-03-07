# SentinelEye — AI Visual Security Inspector

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688.svg)](https://fastapi.tiangolo.com)
[![Gemini](https://img.shields.io/badge/Gemini-2.0--flash-4285F4.svg)](https://ai.google.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/demo-live-brightgreen.svg)](https://sentinel-eye-demo.netlify.app)

An AI agent that **visually navigates** web applications, takes screenshots, and uses **Gemini multimodal vision** to identify security vulnerabilities — no DOM parsing or API access needed.

> Built for the [Frostbyte Hackathon](https://frostbyte-hackathon.devpost.com/) — Cybersecurity & Privacy track.

**[Live Demo](https://sentinel-eye-demo.netlify.app)** | **[Devpost](https://devpost.com/software/sentinel-eye)**

---

## How It Works

```
User enters URL
       |
  [Playwright Browser]
       |
  Crawl & Screenshot (up to N pages)
       |
  [Gemini Vision API]
       |
  AI Security Analysis (10 categories)
       |
  [Report Generator]
       |
  Risk-scored report with findings & recommendations
```

SentinelEye uses a **three-agent pipeline**:

1. **Navigator Agent** — Playwright crawls the target site, captures full-page screenshots, and collects HTTP headers + cookies
2. **Analyzer Agent** — Each screenshot + metadata is sent to Gemini Vision for multimodal security analysis
3. **Reporter Agent** — Findings are aggregated with weighted risk scoring into a structured report

## Security Checks Performed

| # | Category | What It Detects |
|---|----------|----------------|
| 1 | **Form Security** | Login forms without CAPTCHA, missing CSRF tokens |
| 2 | **HTTPS Verification** | Mixed content, insecure connections |
| 3 | **Error Exposure** | Stack traces, debug info visible on page |
| 4 | **Header Analysis** | Missing CSP, HSTS, X-Frame-Options, etc. |
| 5 | **Cookie Analysis** | Missing Secure/HttpOnly/SameSite flags |
| 6 | **Input Validation** | Forms without client-side validation |
| 7 | **Info Disclosure** | Version numbers, server info exposure |
| 8 | **Authentication** | No rate limiting, missing 2FA indicators |
| 9 | **SSL/TLS** | Certificate issues, non-HTTPS resources |
| 10 | **UI Security** | Clickjacking risk, suspicious external links |

## Screenshots

<details>
<summary>Click to expand screenshots</summary>

### Home — Enter a URL to scan
![SentinelEye home screen](docs/screenshot-home.png)

### Scan in progress
![Scan progress](docs/screenshot-scanning.png)

### Security report with findings
![Security report](docs/screenshot-report.png)

</details>

## Quick Start

### Prerequisites

- Python 3.11+
- A [Google API Key](https://aistudio.google.com/apikey) with Gemini access

### Setup

```bash
# Clone the repository
git clone https://github.com/narissarah/sentinel-eye.git
cd sentinel-eye

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r backend/requirements.txt

# Install Playwright browsers
playwright install chromium

# Set your Gemini API key
export GOOGLE_API_KEY="your-api-key-here"

# Run the server
uvicorn backend.main:app --reload --port 8080
```

Open **http://localhost:8080**, enter a URL, and start scanning.

### Docker

```bash
docker build -t sentinel-eye .
docker run -p 8080:8080 -e GOOGLE_API_KEY="your-key" sentinel-eye
```

## Deployment

### Render (recommended for free hosting)

1. Fork this repo
2. Connect to [Render](https://render.com)
3. Create a new **Web Service** from your repo
4. Select **Docker** as the environment
5. Add `GOOGLE_API_KEY` as an environment variable
6. Deploy

A `render.yaml` is included for one-click deploys via Render Blueprints.

### Google Cloud Run

```bash
gcloud config set project YOUR_PROJECT_ID

gcloud builds submit \
  --substitutions=_GOOGLE_API_KEY="your-key",_GCS_BUCKET_NAME="your-bucket" \
  --config=cloudbuild.yaml
```

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GOOGLE_API_KEY` | Yes | Gemini API key from [AI Studio](https://aistudio.google.com/apikey) |
| `GCS_BUCKET_NAME` | No | GCS bucket for report storage |
| `GEMINI_MODEL` | No | Model name (default: `gemini-2.0-flash`) |
| `SCREENSHOT_DIR` | No | Custom screenshot directory |

## Tech Stack

- **[Gemini Vision API](https://ai.google.dev/)** — Multimodal AI for visual security analysis
- **[Playwright](https://playwright.dev/)** — Headless browser automation & screenshot capture
- **[FastAPI](https://fastapi.tiangolo.com/)** — Async Python backend
- **[Pydantic](https://docs.pydantic.dev/)** — Data validation & serialization

## Project Structure

```
sentinel-eye/
├── backend/
│   ├── main.py              # FastAPI app with scan endpoints
│   ├── agents/
│   │   ├── navigator.py     # Playwright navigation & screenshot capture
│   │   ├── analyzer.py      # Gemini vision security analysis
│   │   └── reporter.py      # Report generation & risk scoring
│   ├── models/
│   │   └── schemas.py       # Pydantic data models
│   └── requirements.txt
├── frontend/
│   └── index.html           # Single-page web UI
├── demo/
│   └── index.html           # Static demo with sample results
├── Dockerfile
├── render.yaml              # Render deployment config
├── cloudbuild.yaml           # Google Cloud Build config
└── README.md
```

## License

MIT
