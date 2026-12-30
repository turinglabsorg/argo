"""Scoped web tools for the isolated agent.

Every request leaves through HTTPBroker, so origin scope, excluded routes, pinned addresses,
permitted methods and request budgets are enforced in one deterministic place.
"""

import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from argo.network import HTTPBroker
from argo.scope import ScopeError, check_authorization, check_path, origin

SNIPPET_BYTES = 8192
MAX_DEPTH = 2
MAX_PAGES = 10
MAX_SKIPPED = 50
LINK_ATTRIBUTES = {"href", "src", "action"}
LINK_SCHEMES = {"http", "https"}


class LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and name in LINK_ATTRIBUTES:
                self.values.append(value)


def clean_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ScopeError("Invalid URL")
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ScopeError("Invalid URL")
    parsed = urlsplit(value)
    if parsed.scheme not in LINK_SCHEMES or not parsed.hostname:
        raise ScopeError("Only credential-free HTTP(S) URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeError("Only credential-free HTTP(S) URLs are allowed")
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


class WebSession:
    def __init__(self, engagement, store, check=lambda: None, origin_limit=None):
        self.engagement = engagement
        self.store = store
        self.check = check
        self.origin_limit = origin_limit
        self.broker = HTTPBroker(engagement, check, allowed_origin=origin_limit)

    @property
    def requests_used(self):
        return self.broker.requests

    def request(self, url, method="GET", body=None, content_type=None, idempotency_key=None):
        self.check()
        check_authorization(self.engagement)
        if self.origin_limit is not None:
            parsed = urlsplit(clean_url(url))
            if origin(f"{parsed.scheme}://{parsed.netloc}") != self.origin_limit:
                raise ScopeError("Origin is outside this block's authorized origin " + self.origin_limit)
        self.broker.deadline = time.monotonic() + self.engagement.limits.max_tool_seconds
        response = self.broker.request(
            clean_url(url), method=method, body=body, content_type=content_type, idempotency_key=idempotency_key
        )
        body = response["body"]
        text = body[:SNIPPET_BYTES].decode("utf-8", errors="replace")
        observation = {key: value for key, value in response.items() if key != "body"}
        evidence = self.store.add(
            "web_observation", {**observation, "requests_used": self.broker.requests}
        )
        result = {
            "evidence_id": evidence,
            "url": response["url"],
            "method": response["method"],
            "status": response["status"],
            "headers": response["headers"],
            "peer_ip": response["peer_ip"],
            "body_sha256": response["body_sha256"],
            "body_bytes": len(body),
            "body": text,
            "body_truncated": len(body) > SNIPPET_BYTES,
        }
        if "request_body_sha256" in response:
            result["request_body_sha256"] = response["request_body_sha256"]
            result["followed_redirects"] = response["followed_redirects"]
        return result

    def crawl(self, url, depth=1, max_pages=5):
        if type(depth) is not int or not 0 <= depth <= MAX_DEPTH:
            raise ValueError("Crawl depth must be an integer between 0 and " + str(MAX_DEPTH))
        if type(max_pages) is not int or not 1 <= max_pages <= MAX_PAGES:
            raise ValueError("Crawl max_pages must be an integer between 1 and " + str(MAX_PAGES))
        start = clean_url(url)
        start_parts = urlsplit(start)
        base = origin(f"{start_parts.scheme}://{start_parts.netloc}")
        if base not in self.engagement.scope.web_origins:
            raise ScopeError("HTTP origin is outside the authorized scope")
        if self.origin_limit is not None and base != self.origin_limit:
            raise ScopeError("Origin is outside this block's authorized origin " + self.origin_limit)
        check_path(start_parts.path or "/", self.engagement.scope.excluded_path_prefixes)
        queue, seen = [(start, 0)], {start}
        pages, not_followed, truncated = [], [], False
        while queue and len(pages) < max_pages:
            self.check()
            target, level = queue.pop(0)
            try:
                page = self.request(target)
            except ScopeError as exc:
                pages.append({"url": target, "error": str(exc)[:300]})
                if "budget exhausted" in str(exc) or "deadline" in str(exc):
                    truncated = True
                    break
                continue
            content_type = page["headers"].get("content-type", "")
            pages.append(
                {
                    "url": page["url"],
                    "status": page["status"],
                    "content_type": content_type,
                    "body_bytes": page["body_bytes"],
                    "body_sha256": page["body_sha256"],
                    "evidence_id": page["evidence_id"],
                }
            )
            if level >= depth or "text/html" not in content_type:
                continue
            links = LinkCollector()
            links.feed(page["body"])
            for value in links.values:
                candidate = urljoin(page["url"], value.strip())
                try:
                    resolved = clean_url(candidate)
                    parts = urlsplit(resolved)
                    if origin(f"{parts.scheme}://{parts.netloc}") != base:
                        raise ScopeError("Cross-origin link")
                    check_path(urlsplit(resolved).path or "/", self.engagement.scope.excluded_path_prefixes)
                except ScopeError:
                    if len(not_followed) < MAX_SKIPPED:
                        not_followed.append(value[:200])
                    continue
                if resolved in seen:
                    continue
                seen.add(resolved)
                if len(queue) + len(pages) < max_pages:
                    queue.append((resolved, level + 1))
                else:
                    truncated = True
                    if len(not_followed) < MAX_SKIPPED:
                        not_followed.append(resolved)
        return {
            "start": start,
            "depth": depth,
            "max_pages": max_pages,
            "pages": pages,
            "fetched": sum(1 for page in pages if "status" in page),
            "not_followed": not_followed,
            "truncated": truncated or bool(queue),
            "requests_used": self.broker.requests,
        }
