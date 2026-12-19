"""Crawler — maps endpoints, forms, and parameters within scope.

Every fetch goes through the ScopedHTTPClient, so the crawler physically
cannot wander off the authorized assets. Links that resolve out of scope
are recorded but not followed.

This is a working breadth-first crawler skeleton; tune depth/limits and
add JS-rendering (e.g. Playwright) later if your apps are SPA-heavy.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from sentinel.core.scope_guard import OutOfScopeError
from sentinel.engine.http_client import ScopedHTTPClient


@dataclass
class Form:
    action: str
    method: str
    inputs: list[str]  # input names


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    params: set[str] = field(default_factory=set)
    out_of_scope: list[str] = field(default_factory=list)


class Crawler:
    def __init__(self, http: ScopedHTTPClient, *, max_pages: int = 200, max_depth: int = 4):
        self.http = http
        self.max_pages = max_pages
        self.max_depth = max_depth

    def crawl(self, base_url: str) -> CrawlResult:
        result = CrawlResult()
        seen: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(base_url, 0)])
        base_host = urlparse(base_url).hostname

        while queue and len(result.pages) < self.max_pages:
            url, depth = queue.popleft()
            if url in seen or depth > self.max_depth:
                continue
            seen.add(url)

            try:
                resp = self.http.get(url)
            except OutOfScopeError:
                result.out_of_scope.append(url)
                continue
            except Exception:  # noqa: BLE001 — network hiccup, skip page
                continue

            result.pages.append(url)
            self._record_query_params(url, result)

            ctype = resp.headers.get("content-type", "")
            if "text/html" not in ctype:
                continue

            soup = BeautifulSoup(resp.text, "lxml")
            self._extract_forms(url, soup, result)

            for a in soup.find_all("a", href=True):
                nxt = urljoin(url, a["href"])
                if urlparse(nxt).hostname == base_host and nxt not in seen:
                    queue.append((nxt, depth + 1))

        return result

    @staticmethod
    def _record_query_params(url: str, result: CrawlResult) -> None:
        q = urlparse(url).query
        for pair in q.split("&"):
            if "=" in pair:
                result.params.add(pair.split("=", 1)[0])

    @staticmethod
    def _extract_forms(page_url: str, soup: BeautifulSoup, result: CrawlResult) -> None:
        for form in soup.find_all("form"):
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "GET").upper()
            inputs = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]
            result.forms.append(Form(action=action, method=method, inputs=inputs))
            result.params.update(inputs)
