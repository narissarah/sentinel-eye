# SentinelEye — AI Visual Security Inspector

An AI agent that visually navigates web applications, takes screenshots, and uses **Gemini multimodal vision** to identify security vulnerabilities — no DOM parsing or API access needed.

## Architecture

```
User → FastAPI Backend → Playwright Browser → Screenshots
                                                    ↓
                                           Gemini Vision API
                                                    ↓
                                         Security Analysis
                                                    ↓
                                        Report Generator → GCS
                                                    ↓
                                         Visual Report to User
```

## Quick Start (Local)

### Prerequisites

- Python 3.11+
- [Google API Key](https://aistudio.google.com/apikey) with Gemini access

### Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USER/sentinel-eye.git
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

Open http://localhost:8080 in your browser, enter a URL, and start scanning.

## Deploy to Google Cloud Run

### Prerequisites

- [Google Cloud SDK](https://cloud.google.com/sdk/docs/install) installed
- A GCP project with billing enabled
- (Optional) A GCS bucket for report storage

### Deploy

```bash
# Set your project
gcloud config set project YOUR_PROJECT_ID

# Deploy with Cloud Build
gcloud builds submit \
  --substitutions=_GOOGLE_API_KEY="your-key",_GCS_BUCKET_NAME="your-bucket" \
  --config=cloudbuild.yaml
```

Or build and deploy the Docker image directly:

```bash
# Build
docker build -t sentinel-eye .

# Run locally with Docker
docker run -p 8080:8080 -e GOOGLE_API_KEY="your-key" sentinel-eye
```

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GOOGLE_API_KEY` | Yes | Gemini API key |
| `GCS_BUCKET_NAME` | No | GCS bucket for report storage |
| `GEMINI_MODEL` | No | Model name (default: `gemini-2.0-flash`) |
| `SCREENSHOT_DIR` | No | Custom screenshot directory |

## Security Checks Performed

1. **Form Security** — Login forms without CAPTCHA, missing CSRF tokens
2. **HTTPS Verification** — Mixed content, insecure connections
3. **Error Exposure** — Stack traces, debug info visible on page
4. **Header Analysis** — Missing CSP, HSTS, X-Frame-Options, etc.
5. **Cookie Analysis** — Missing Secure/HttpOnly/SameSite flags
6. **Input Validation** — Forms without client-side validation
7. **Information Disclosure** — Version numbers, server info exposure
8. **Authentication** — No rate limiting, missing 2FA indicators
9. **SSL/TLS** — Certificate issues, non-HTTPS connections
10. **UI Security** — Clickjacking risk, suspicious external links

## Tech Stack

- **Gemini API** (google-genai SDK) — multimodal vision analysis
- **Playwright** — headless browser automation
- **FastAPI** — async Python backend
- **Google Cloud Run** — serverless deployment
- **Google Cloud Storage** — report persistence

## Project Structure

```
sentinel-eye/
├── backend/
│   ├── main.py              # FastAPI app with scan endpoints
│   ├── agents/
│   │   ├── navigator.py     # Playwright navigation & screenshot capture
│   │   ├── analyzer.py      # Gemini vision security analysis
│   │   └── reporter.py      # Report generation & GCS upload
│   ├── models/
│   │   └── schemas.py       # Pydantic data models
│   └── requirements.txt
├── frontend/
│   └── index.html           # Single-page web UI
├── Dockerfile
├── cloudbuild.yaml
└── README.md
```

## License

MIT
