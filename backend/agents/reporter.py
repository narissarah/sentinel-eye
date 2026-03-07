"""Report generator for SentinelEye.

Aggregates page analyses into a structured SecurityReport with
risk scoring and severity summaries. Optionally uploads to GCS.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone

from backend.models.schemas import (
    Finding,
    PageAnalysis,
    SecurityReport,
    SeverityLevel,
)

logger = logging.getLogger(__name__)

SEVERITY_WEIGHTS: dict[SeverityLevel, float] = {
    SeverityLevel.CRITICAL: 10.0,
    SeverityLevel.HIGH: 7.0,
    SeverityLevel.MEDIUM: 4.0,
    SeverityLevel.LOW: 1.5,
    SeverityLevel.INFO: 0.5,
}


def generate_report(
    target_url: str,
    analyses: list[PageAnalysis],
    scan_id: str | None = None,
) -> SecurityReport:
    """Generate a SecurityReport from page analyses.

    Args:
        target_url: The original target URL.
        analyses: List of PageAnalysis results from the analyzer.
        scan_id: Optional scan ID (auto-generated if not provided).

    Returns:
        A fully populated SecurityReport.
    """
    all_findings: list[Finding] = []
    for analysis in analyses:
        all_findings.extend(analysis.findings)

    severity_summary = _count_severities(all_findings)
    risk_score = _calculate_risk_score(all_findings)
    summary = _generate_summary(target_url, analyses, all_findings, risk_score)

    report = SecurityReport(
        target_url=str(target_url),
        scanned_at=datetime.now(timezone.utc),
        pages_scanned=len(analyses),
        total_findings=len(all_findings),
        severity_summary=severity_summary,
        pages=analyses,
        overall_risk_score=risk_score,
        summary=summary,
    )

    if scan_id:
        report.scan_id = scan_id

    logger.info(
        "Report generated: %d findings, risk score %.1f/10",
        len(all_findings),
        risk_score,
    )
    return report


def _count_severities(findings: list[Finding]) -> dict[str, int]:
    """Count findings by severity level."""
    counts: dict[str, int] = {}
    for level in SeverityLevel:
        count = sum(1 for f in findings if f.severity == level)
        if count > 0:
            counts[level.value] = count
    return counts


def _calculate_risk_score(findings: list[Finding]) -> float:
    """Calculate overall risk score (0-10 scale).

    Score is based on weighted sum of findings, capped at 10.
    """
    if not findings:
        return 0.0

    total_weight = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    # Normalize: a single critical finding = ~5/10, several = closer to 10
    score = min(10.0, total_weight / 2.0)
    return round(score, 1)


def _generate_summary(
    target_url: str,
    analyses: list[PageAnalysis],
    findings: list[Finding],
    risk_score: float,
) -> str:
    """Generate a human-readable summary of the scan."""
    if not findings:
        return (
            f"Security scan of {target_url} completed. "
            f"{len(analyses)} page(s) analyzed. "
            "No security issues were identified."
        )

    risk_label = "Low"
    if risk_score >= 7:
        risk_label = "Critical"
    elif risk_score >= 5:
        risk_label = "High"
    elif risk_score >= 3:
        risk_label = "Medium"

    critical_count = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL)
    high_count = sum(1 for f in findings if f.severity == SeverityLevel.HIGH)

    parts = [
        f"Security scan of {target_url} completed.",
        f"{len(analyses)} page(s) analyzed with {len(findings)} finding(s).",
        f"Overall risk: {risk_label} ({risk_score}/10).",
    ]

    if critical_count:
        parts.append(f"{critical_count} critical issue(s) require immediate attention.")
    if high_count:
        parts.append(f"{high_count} high-severity issue(s) detected.")

    return " ".join(parts)


async def upload_report_to_gcs(report: SecurityReport) -> str | None:
    """Upload report JSON to Google Cloud Storage if configured.

    Returns the GCS URI if uploaded, None otherwise.
    """
    bucket_name = os.environ.get("GCS_BUCKET_NAME")
    if not bucket_name:
        logger.info("GCS_BUCKET_NAME not set, skipping upload")
        return None

    try:
        from google.cloud import storage

        client = storage.Client()
        bucket = client.bucket(bucket_name)
        blob_name = f"reports/{report.scan_id}.json"
        blob = bucket.blob(blob_name)

        report_json = report.model_dump_json(indent=2)
        blob.upload_from_string(report_json, content_type="application/json")

        gcs_uri = f"gs://{bucket_name}/{blob_name}"
        logger.info("Report uploaded to %s", gcs_uri)
        return gcs_uri
    except Exception as exc:
        logger.error("Failed to upload report to GCS: %s", exc)
        return None
