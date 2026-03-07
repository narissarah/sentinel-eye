"""Pydantic models for SentinelEye API."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, HttpUrl


# ── Enums ──────────────────────────────────────────────────────────────


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    NAVIGATING = "navigating"
    ANALYZING = "analyzing"
    GENERATING_REPORT = "generating_report"
    COMPLETED = "completed"
    FAILED = "failed"


# ── Request / Response ─────────────────────────────────────────────────


class ScanRequest(BaseModel):
    url: HttpUrl
    max_pages: int = Field(default=5, ge=1, le=20, description="Max pages to crawl")


class ScanStatusResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    progress: str = ""
    report: Optional[SecurityReport] = None


# ── Internal domain models ─────────────────────────────────────────────


class CookieInfo(BaseModel):
    """Typed representation of a browser cookie for security analysis."""

    name: str = ""
    domain: str = ""
    path: str = "/"
    secure: bool = False
    httpOnly: bool = False
    sameSite: str = ""
    expires: float = -1


class PageScreenshot(BaseModel):
    url: str
    screenshot_path: str
    page_title: str = ""
    response_status: int = 200
    response_headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[CookieInfo] = Field(default_factory=list)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    category: str
    title: str
    severity: SeverityLevel
    description: str
    recommendation: str
    page_url: str = ""
    evidence: str = ""


class PageAnalysis(BaseModel):
    url: str
    page_title: str = ""
    findings: list[Finding] = Field(default_factory=list)


class SecurityReport(BaseModel):
    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    target_url: str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    pages_scanned: int = 0
    total_findings: int = 0
    severity_summary: dict[str, int] = Field(default_factory=dict)
    pages: list[PageAnalysis] = Field(default_factory=list)
    overall_risk_score: float = 0.0
    summary: str = ""


# Resolve forward reference
ScanStatusResponse.model_rebuild()
