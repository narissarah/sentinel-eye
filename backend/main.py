"""FastAPI backend for SentinelEye — AI Visual Security Inspector."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import uuid
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from backend.agents.navigator import navigate_and_capture
from backend.agents.analyzer import AnalyzerConfigError, analyze_pages, validate_api_key
from backend.agents.reporter import generate_report, upload_report_to_gcs
from backend.models.schemas import (
    ScanRequest,
    ScanStatus,
    ScanStatusResponse,
    SecurityReport,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def _check_startup_config() -> None:
    """Log warnings for missing configuration at import time."""
    key = os.environ.get("GOOGLE_API_KEY", "").strip()
    if not key or key == "your-gemini-api-key-here":
        logger.warning(
            "⚠️  GOOGLE_API_KEY is not configured! "
            "Scans will fail until a valid API key is set. "
            "Get one at https://aistudio.google.com/apikey"
        )


_check_startup_config()

app = FastAPI(
    title="SentinelEye",
    description="AI Visual Security Inspector powered by Gemini",
    version="1.0.0",
)

# CORS: restrict origins in production; fallback to * for local dev only
_allowed_origins = os.environ.get("CORS_ORIGINS", "http://localhost:8080").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# In-memory scan state (sufficient for hackathon demo)
scans: dict[str, dict] = {}

# Concurrency guard: limit simultaneous scans to prevent resource exhaustion
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "3"))
_scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

# Maximum stored scan results before oldest are evicted
MAX_STORED_SCANS = int(os.environ.get("MAX_STORED_SCANS", "50"))


def _validate_scan_target(url: str) -> None:
    """Validate that the target URL is safe to scan (SSRF protection).

    Blocks private/reserved IPs, localhost, link-local, and cloud metadata
    endpoints to prevent Server-Side Request Forgery attacks.

    Raises:
        HTTPException: If the URL resolves to a blocked address.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        raise HTTPException(status_code=400, detail="Invalid URL: no hostname")

    # Block obvious localhost/metadata hostnames
    blocked_hostnames = {"localhost", "127.0.0.1", "0.0.0.0", "[::1]", "metadata.google.internal"}
    if hostname.lower() in blocked_hostnames:
        raise HTTPException(status_code=400, detail="Scanning internal/localhost addresses is not allowed")

    # Resolve hostname and check IP
    try:
        resolved_ips = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Cannot resolve hostname: {hostname}")

    for family, _, _, _, sockaddr in resolved_ips:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local:
            raise HTTPException(
                status_code=400,
                detail="Scanning private/internal network addresses is not allowed",
            )


def _evict_old_scans() -> None:
    """Remove oldest completed/failed scans if over the storage limit."""
    if len(scans) <= MAX_STORED_SCANS:
        return
    # Evict oldest completed/failed scans first
    evictable = [
        sid for sid, s in scans.items()
        if s["status"] in (ScanStatus.COMPLETED, ScanStatus.FAILED)
    ]
    for sid in evictable[: len(scans) - MAX_STORED_SCANS]:
        del scans[sid]


@app.post("/api/scan", response_model=ScanStatusResponse)
async def start_scan(request: ScanRequest):
    """Start a new security scan for the given URL."""
    target_url = str(request.url)

    # Fail fast if API key is missing — don't waste time navigating
    try:
        validate_api_key()
    except AnalyzerConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    # SSRF protection: validate target before scanning
    _validate_scan_target(target_url)

    # Check concurrent scan limit
    active = sum(1 for s in scans.values() if s["status"] not in (ScanStatus.COMPLETED, ScanStatus.FAILED))
    if active >= MAX_CONCURRENT_SCANS:
        raise HTTPException(status_code=429, detail="Too many concurrent scans. Please try again later.")

    _evict_old_scans()

    scan_id = uuid.uuid4().hex[:12]
    scans[scan_id] = {
        "status": ScanStatus.QUEUED,
        "progress": "Scan queued",
        "report": None,
    }
    asyncio.create_task(_run_scan(scan_id, target_url, request.max_pages))
    return ScanStatusResponse(
        scan_id=scan_id,
        status=ScanStatus.QUEUED,
        progress="Scan queued",
    )


@app.get("/api/scan/{scan_id}", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """Get the status and results of a scan."""
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    state = scans[scan_id]
    return ScanStatusResponse(
        scan_id=scan_id,
        status=state["status"],
        progress=state["progress"],
        report=state["report"],
    )


@app.get("/api/health")
async def health():
    """Health check endpoint with configuration status."""
    api_configured = True
    api_error = None
    try:
        validate_api_key()
    except AnalyzerConfigError as exc:
        api_configured = False
        api_error = str(exc)

    return {
        "status": "healthy" if api_configured else "degraded",
        "service": "sentinel-eye",
        "google_api_key_configured": api_configured,
        **({"api_key_error": api_error} if api_error else {}),
    }


# Serve frontend
app.mount("/static", StaticFiles(directory="frontend"), name="static")


@app.get("/")
async def serve_frontend():
    """Serve the frontend UI."""
    return FileResponse("frontend/index.html")


SCAN_TIMEOUT_SECONDS = int(os.environ.get("SCAN_TIMEOUT_SECONDS", "300"))


async def _run_scan(scan_id: str, target_url: str, max_pages: int):
    """Execute the full scan pipeline in the background.

    Applies a global timeout to prevent runaway scans and cleans up
    temporary screenshot files after the report is generated.
    """
    screenshot_paths: list[str] = []

    try:
        async with asyncio.timeout(SCAN_TIMEOUT_SECONDS):
            # Phase 1: Navigate and capture screenshots
            scans[scan_id]["status"] = ScanStatus.NAVIGATING
            scans[scan_id]["progress"] = "Starting browser navigation..."

            async def nav_progress(msg: str):
                scans[scan_id]["progress"] = msg

            screenshots = await navigate_and_capture(
                target_url, max_pages=max_pages, on_progress=nav_progress
            )

            if not screenshots:
                scans[scan_id]["status"] = ScanStatus.FAILED
                scans[scan_id]["progress"] = "No pages could be captured"
                return

            screenshot_paths = [s.screenshot_path for s in screenshots]

            # Phase 2: Analyze with Gemini
            scans[scan_id]["status"] = ScanStatus.ANALYZING
            scans[scan_id]["progress"] = "Analyzing screenshots with Gemini AI..."

            async def analysis_progress(msg: str):
                scans[scan_id]["progress"] = msg

            analyses = await analyze_pages(screenshots, on_progress=analysis_progress)

            # Phase 3: Generate report
            scans[scan_id]["status"] = ScanStatus.GENERATING_REPORT
            scans[scan_id]["progress"] = "Generating security report..."

            report = generate_report(target_url, analyses, scan_id=scan_id)

            # Optional: upload to GCS
            await upload_report_to_gcs(report)

            scans[scan_id]["status"] = ScanStatus.COMPLETED
            scans[scan_id]["progress"] = "Scan complete"
            scans[scan_id]["report"] = report

    except TimeoutError:
        logger.error("Scan %s timed out after %ds", scan_id, SCAN_TIMEOUT_SECONDS)
        scans[scan_id]["status"] = ScanStatus.FAILED
        scans[scan_id]["progress"] = (
            f"Scan timed out after {SCAN_TIMEOUT_SECONDS}s. "
            "The target site may be slow or unresponsive."
        )

    except AnalyzerConfigError as exc:
        # Configuration errors get clear, actionable messages
        logger.error("Scan %s config error: %s", scan_id, exc)
        scans[scan_id]["status"] = ScanStatus.FAILED
        scans[scan_id]["progress"] = str(exc)

    except Exception as exc:
        logger.exception("Scan %s failed: %s", scan_id, exc)
        scans[scan_id]["status"] = ScanStatus.FAILED
        # Provide useful error context without leaking internals
        error_type = type(exc).__name__
        if "api_key" in str(exc).lower() or "authenticate" in str(exc).lower():
            scans[scan_id]["progress"] = (
                "Scan failed: API authentication error. "
                "Check that GOOGLE_API_KEY is valid."
            )
        elif "timeout" in str(exc).lower() or "timed out" in str(exc).lower():
            scans[scan_id]["progress"] = (
                "Scan failed: Connection timed out. "
                "The target site may be unreachable."
            )
        else:
            scans[scan_id]["progress"] = f"Scan failed: {error_type} — check server logs for details"

    finally:
        # Cleanup: remove temporary screenshot files
        for path in screenshot_paths:
            try:
                if os.path.exists(path):
                    os.remove(path)
            except OSError:
                pass
