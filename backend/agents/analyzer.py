"""Gemini multimodal vision security analyzer for SentinelEye.

Sends page screenshots + metadata to Gemini for AI-powered security analysis.
Uses the google-genai SDK as required by the hackathon.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from google import genai
from google.genai import types

from backend.models.schemas import Finding, PageAnalysis, PageScreenshot, SeverityLevel

logger = logging.getLogger(__name__)


class AnalyzerConfigError(Exception):
    """Raised when the analyzer is misconfigured (e.g. missing API key)."""

GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")

SECURITY_ANALYSIS_PROMPT = """You are SentinelEye, an expert AI security auditor. Analyze this webpage screenshot and its metadata for security vulnerabilities.

## Page Metadata
- URL: {url}
- Page Title: {page_title}
- HTTP Status: {status_code}
- Response Headers: {headers}
- Cookies: {cookies}

## Security Checks to Perform
1. **Visual form analysis**: Login forms without CAPTCHA, password fields without strength indicators, forms missing CSRF tokens
2. **HTTPS verification**: Check if URL uses HTTPS, look for mixed content indicators
3. **Error page analysis**: Stack traces, debug info, detailed error messages visible
4. **Header analysis**: Check for missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, Referrer-Policy, Permissions-Policy)
5. **Cookie analysis**: Cookies missing Secure flag, HttpOnly flag, or SameSite attribute
6. **Input validation**: Forms without visible client-side validation, missing input constraints
7. **Information disclosure**: Version numbers, server info, technology stack exposure in page content
8. **Authentication checks**: No rate limiting indicators, no 2FA option visible, no account lockout
9. **SSL/TLS**: Non-HTTPS connections, mixed content
10. **General UI security**: Clickjacking risk, open redirects, suspicious external links

## Output Format
Return a JSON array of findings. Each finding must have:
- "category": one of ["form_security", "https", "error_exposure", "headers", "cookies", "input_validation", "info_disclosure", "authentication", "ssl_tls", "ui_security"]
- "title": short descriptive title
- "severity": one of ["critical", "high", "medium", "low", "info"]
- "description": detailed description of the vulnerability
- "recommendation": actionable fix recommendation
- "evidence": what you observed (visual or from metadata)

Only report genuine findings. If the page looks secure, return an empty array [].
Return ONLY the JSON array, no markdown or other text."""


def validate_api_key() -> str:
    """Return the GOOGLE_API_KEY or raise a clear error if missing."""
    key = os.environ.get("GOOGLE_API_KEY", "").strip()
    if not key or key == "your-gemini-api-key-here":
        raise AnalyzerConfigError(
            "GOOGLE_API_KEY is not configured. "
            "Set it in your .env file or environment variables. "
            "Get a key at https://aistudio.google.com/apikey"
        )
    return key


async def analyze_page(screenshot: PageScreenshot) -> PageAnalysis:
    """Analyze a single page screenshot with Gemini vision.

    Args:
        screenshot: PageScreenshot with path to screenshot and metadata.

    Returns:
        PageAnalysis with list of security findings.

    Raises:
        AnalyzerConfigError: If GOOGLE_API_KEY is missing or invalid.
    """
    api_key = validate_api_key()
    client = genai.Client(api_key=api_key)

    # Read screenshot
    image_path = Path(screenshot.screenshot_path)
    if not image_path.exists():
        logger.error("Screenshot not found: %s", screenshot.screenshot_path)
        return PageAnalysis(
            url=screenshot.url,
            page_title=screenshot.page_title,
            findings=[
                Finding(
                    category="error",
                    title="Screenshot Missing",
                    severity=SeverityLevel.INFO,
                    description=f"Screenshot file not found: {screenshot.screenshot_path}",
                    recommendation="This is an internal error. Try rescanning.",
                    page_url=screenshot.url,
                )
            ],
        )

    image_bytes = image_path.read_bytes()

    # Serialize Pydantic models to dicts for JSON formatting
    cookies_data = [c.model_dump() for c in screenshot.cookies] if screenshot.cookies else []

    prompt = SECURITY_ANALYSIS_PROMPT.format(
        url=screenshot.url,
        page_title=screenshot.page_title,
        status_code=screenshot.response_status,
        headers=json.dumps(screenshot.response_headers, indent=2),
        cookies=json.dumps(cookies_data, indent=2),
    )

    try:
        response = await client.aio.models.generate_content(
            model=GEMINI_MODEL,
            contents=[
                types.Content(
                    parts=[
                        types.Part.from_bytes(data=image_bytes, mime_type="image/png"),
                        types.Part.from_text(text=prompt),
                    ]
                )
            ],
            config=types.GenerateContentConfig(
                temperature=0.1,
                max_output_tokens=4096,
            ),
        )
    except Exception as exc:
        logger.error("Gemini API call failed for %s: %s", screenshot.url, exc)
        return PageAnalysis(
            url=screenshot.url,
            page_title=screenshot.page_title,
            findings=[
                Finding(
                    category="error",
                    title="Analysis Error",
                    severity=SeverityLevel.INFO,
                    description=f"Could not analyze page: {exc}",
                    recommendation="Retry the scan or check API key configuration.",
                    page_url=screenshot.url,
                )
            ],
        )

    # Guard against empty/missing response text
    response_text = getattr(response, "text", None)
    if not response_text:
        logger.warning("Gemini returned empty response for %s", screenshot.url)
        return PageAnalysis(url=screenshot.url, page_title=screenshot.page_title)

    findings = _parse_findings(response_text, screenshot.url)
    return PageAnalysis(
        url=screenshot.url,
        page_title=screenshot.page_title,
        findings=findings,
    )


async def analyze_pages(
    screenshots: list[PageScreenshot],
    on_progress: callable | None = None,
) -> list[PageAnalysis]:
    """Analyze multiple page screenshots sequentially.

    Args:
        screenshots: List of PageScreenshot objects.
        on_progress: Optional async callback(message: str).

    Returns:
        List of PageAnalysis results.
    """
    analyses: list[PageAnalysis] = []

    for i, screenshot in enumerate(screenshots):
        if on_progress:
            await on_progress(
                f"Analyzing page {i + 1}/{len(screenshots)}: {screenshot.url}"
            )
        analysis = await analyze_page(screenshot)
        analyses.append(analysis)

    return analyses


def _parse_findings(response_text: str, page_url: str) -> list[Finding]:
    """Parse Gemini response text into Finding objects."""
    text = response_text.strip()

    # Strip markdown code fences if present
    if text.startswith("```"):
        lines = text.split("\n")
        lines = lines[1:]  # Remove opening fence
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)

    try:
        raw_findings = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("Failed to parse Gemini response as JSON: %.200s", text)
        return []

    if not isinstance(raw_findings, list):
        logger.warning("Gemini response is not a JSON array")
        return []

    findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        try:
            severity = item.get("severity", "info").lower()
            if severity not in SeverityLevel.__members__.values():
                severity = "info"

            findings.append(
                Finding(
                    category=item.get("category", "unknown"),
                    title=item.get("title", "Untitled Finding"),
                    severity=SeverityLevel(severity),
                    description=item.get("description", ""),
                    recommendation=item.get("recommendation", ""),
                    page_url=page_url,
                    evidence=item.get("evidence", ""),
                )
            )
        except Exception as exc:
            logger.warning("Skipping malformed finding: %s", exc)

    return findings
