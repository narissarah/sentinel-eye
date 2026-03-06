"""FastAPI backend for SentinelEye — AI Visual Security Inspector."""

from __future__ import annotations

import asyncio
import logging
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from backend.agents.navigator import navigate_and_capture
from backend.agents.analyzer import analyze_pages
from backend.agents.reporter import generate_report, upload_report_to_gcs
from backend.models.schemas import (
    ScanRequest,
    ScanStatus,
    ScanStatusResponse,
    SecurityReport,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(
    title="SentinelEye",
    description="AI Visual Security Inspector powered by Gemini",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory scan state (sufficient for hackathon demo)
scans: dict[str, dict] = {}


@app.post("/api/scan", response_model=ScanStatusResponse)
async def start_scan(request: ScanRequest):
    """Start a new security scan for the given URL."""
    scan_id = uuid.uuid4().hex[:12]
    scans[scan_id] = {
        "status": ScanStatus.QUEUED,
        "progress": "Scan queued",
        "report": None,
    }
    asyncio.create_task(_run_scan(scan_id, str(request.url), request.max_pages))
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
    """Health check endpoint."""
    return {"status": "healthy", "service": "sentinel-eye"}


# Serve frontend
app.mount("/static", StaticFiles(directory="frontend"), name="static")


@app.get("/")
async def serve_frontend():
    """Serve the frontend UI."""
    return FileResponse("frontend/index.html")


async def _run_scan(scan_id: str, target_url: str, max_pages: int):
    """Execute the full scan pipeline in the background."""
    try:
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

    except Exception as exc:
        logger.exception("Scan %s failed: %s", scan_id, exc)
        scans[scan_id]["status"] = ScanStatus.FAILED
        scans[scan_id]["progress"] = f"Scan failed: {exc}"
