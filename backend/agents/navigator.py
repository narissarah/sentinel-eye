"""Playwright-based navigation agent for SentinelEye.

Crawls target websites, captures screenshots, response headers, and cookies
for downstream security analysis by the Gemini vision analyzer.
"""

from __future__ import annotations

import logging
import os
import tempfile
from urllib.parse import urlparse

from playwright.async_api import async_playwright, Page, BrowserContext, TimeoutError as PlaywrightTimeout

from backend.models.schemas import CookieInfo, PageScreenshot

logger = logging.getLogger(__name__)

SCREENSHOT_DIR = os.environ.get(
    "SCREENSHOT_DIR", os.path.join(tempfile.gettempdir(), "sentinel-eye-screenshots")
)


async def navigate_and_capture(
    target_url: str,
    max_pages: int = 5,
    on_progress: callable | None = None,
) -> list[PageScreenshot]:
    """Navigate a website and capture screenshots with metadata.

    Args:
        target_url: Starting URL to scan.
        max_pages: Maximum number of pages to visit.
        on_progress: Optional async callback(message: str) for progress updates.

    Returns:
        List of PageScreenshot objects with screenshot paths and metadata.
    """
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    visited: set[str] = set()
    queue: list[str] = [str(target_url)]
    results: list[PageScreenshot] = []
    base_domain = urlparse(str(target_url)).netloc

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            context: BrowserContext = await browser.new_context(
                viewport={"width": 1280, "height": 900},
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
            )
            page: Page = await context.new_page()

            while queue and len(results) < max_pages:
                url = queue.pop(0)
                normalized = _normalize_url(url)

                if normalized in visited:
                    continue
                visited.add(normalized)

                if on_progress:
                    await on_progress(f"Navigating to {url} ({len(results) + 1}/{max_pages})")

                try:
                    response = await page.goto(url, wait_until="networkidle", timeout=30_000)
                except PlaywrightTimeout:
                    # networkidle can hang on sites with persistent connections
                    # (WebSockets, SSE, long-polling); fall back to domcontentloaded
                    logger.info("networkidle timeout for %s, retrying with domcontentloaded", url)
                    try:
                        response = await page.goto(url, wait_until="domcontentloaded", timeout=15_000)
                    except PlaywrightTimeout:
                        logger.warning("Timeout navigating to %s (both strategies)", url)
                        continue
                    except Exception as exc:
                        logger.warning("Failed to navigate to %s on retry: %s", url, exc)
                        continue
                except Exception as exc:
                    logger.warning("Failed to navigate to %s: %s", url, exc)
                    continue

                # Wait for any lazy-loaded content
                await page.wait_for_timeout(1000)

                # Capture screenshot (wrapped in error boundary)
                screenshot_path = os.path.join(
                    SCREENSHOT_DIR, f"page_{len(results):03d}.png"
                )
                try:
                    await page.screenshot(path=screenshot_path, full_page=True)
                except Exception as exc:
                    logger.warning("Failed to capture screenshot for %s: %s", url, exc)
                    continue

                # Gather metadata (each wrapped to avoid one failure losing all data)
                response_headers: dict[str, str] = {}
                status_code = 200
                if response:
                    status_code = response.status
                    try:
                        response_headers = await response.all_headers()
                    except Exception as exc:
                        logger.warning("Failed to read headers for %s: %s", url, exc)

                cookies: list[dict] = []
                try:
                    raw_cookies = await context.cookies(url)
                    cookies = [_cookie_to_dict(c) for c in raw_cookies]
                except Exception as exc:
                    logger.warning("Failed to read cookies for %s: %s", url, exc)

                title = ""
                try:
                    title = await page.title()
                except Exception as exc:
                    logger.warning("Failed to read page title for %s: %s", url, exc)

                results.append(
                    PageScreenshot(
                        url=url,
                        screenshot_path=screenshot_path,
                        page_title=title,
                        response_status=status_code,
                        response_headers=response_headers,
                        cookies=cookies,
                    )
                )

                # Discover same-domain links for further crawling
                if len(results) < max_pages:
                    discovered = await _extract_links(page, base_domain)
                    for link in discovered:
                        if _normalize_url(link) not in visited:
                            queue.append(link)
        finally:
            await browser.close()

    logger.info("Captured %d pages for %s", len(results), target_url)
    return results


async def _extract_links(page: Page, base_domain: str) -> list[str]:
    """Extract same-domain links from the current page."""
    try:
        hrefs = await page.eval_on_selector_all(
            "a[href]",
            "els => els.map(e => e.href).filter(h => h.startsWith('http'))",
        )
    except Exception:
        return []

    same_domain: list[str] = []
    for href in hrefs:
        parsed = urlparse(href)
        if parsed.netloc == base_domain and parsed.scheme in ("http", "https"):
            clean = href.split("#")[0].rstrip("/")
            if clean not in same_domain:
                same_domain.append(clean)
    return same_domain[:20]  # Cap discovery per page


def _normalize_url(url: str) -> str:
    """Normalize URL for deduplication."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def _cookie_to_dict(cookie: dict) -> CookieInfo:
    """Convert Playwright cookie object to a typed CookieInfo model."""
    return CookieInfo(
        name=cookie.get("name", ""),
        domain=cookie.get("domain", ""),
        path=cookie.get("path", "/"),
        secure=cookie.get("secure", False),
        httpOnly=cookie.get("httpOnly", False),
        sameSite=cookie.get("sameSite", ""),
        expires=cookie.get("expires", -1),
    )
