"""Live site inspection: fetch the page once and count what it loads.

Safety rules: only http(s), only standard web ports, the host must resolve to a
public address (no localhost / RFC1918 / link-local), redirects are followed
manually for at most five hops, and at most ~600 KB of HTML is read.
"""
from __future__ import annotations

import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from phishprobe.trackers import (
    SKIP_TRACKING_CATEGORIES,
    is_tracking_cookie,
    match_inline,
    match_vendor,
)
from phishprobe.urlutils import is_ip, registrable_domain, resolve_public_addresses

REDIRECT_CODES = {301, 302, 303, 307, 308}
ALLOWED_PORTS = {None, 80, 443, 8080, 8443}
USER_AGENT = "Mozilla/5.0 (compatible; PhishProbe/2.0; +https://localhost)"
BROWSER_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.8",
}


class _DocParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self._in_script = False
        self._script_buffer: list[str] = []
        self.inline_scripts: list[str] = []
        self.script_urls: list[str] = []
        self.iframe_urls: list[str] = []
        self.img_urls: list[str] = []
        self.link_urls: list[str] = []
        self.forms: list[dict] = []
        self._current_form: dict | None = None
        self.meta_refresh: str | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        data = {key.lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            if data.get("src"):
                self.script_urls.append(data["src"])
            else:
                self._in_script = True
                self._script_buffer = []
        elif tag == "iframe":
            if data.get("src"):
                self.iframe_urls.append(data["src"])
        elif tag == "img":
            if data.get("src"):
                self.img_urls.append(data["src"])
        elif tag == "link":
            if data.get("href"):
                self.link_urls.append(data["href"])
        elif tag == "form":
            self._current_form = {"action": data.get("action", ""), "password": False}
            self.forms.append(self._current_form)
        elif tag == "input":
            if data.get("type", "").lower() == "password" and self._current_form is not None:
                self._current_form["password"] = True
        elif tag == "meta":
            if data.get("http-equiv", "").lower() == "refresh":
                self.meta_refresh = data.get("content")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            if self._in_script:
                self.inline_scripts.append("".join(self._script_buffer))
                self._script_buffer = []
                self._in_script = False
        elif tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_script:
            self._script_buffer.append(data)


def _absolute(base_url: str, candidate: str) -> str | None:
    candidate = (candidate or "").strip()
    if not candidate or candidate.startswith(("data:", "javascript:", "mailto:", "#")):
        return None
    try:
        return urljoin(base_url, candidate)
    except ValueError:
        return None


def _cookie_headers(headers: list[str]) -> list[str]:
    names: list[str] = []
    for header in headers:
        first = header.split(";", 1)[0]
        if "=" in first:
            names.append(first.split("=", 1)[0].strip())
    return names


def scan_html(base_url: str, html: str, set_cookie_headers: list[str] | None = None) -> dict:
    """Static analysis of one HTML document. Never touches the network."""
    parser = _DocParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed markup must not break the scan
        pass

    site_host = urlsplit(base_url).hostname or ""
    site_domain = registrable_domain(site_host)

    trackers: dict[tuple[str, str], dict] = {}
    third_party: set[str] = set()
    external_iframes = 0

    def note(vendor: str, category: str, domain: str | None) -> None:
        entry = trackers.setdefault(
            (vendor, category),
            {"vendor": vendor, "category": category, "domains": set(), "hits": 0},
        )
        entry["hits"] += 1
        if domain:
            entry["domains"].add(domain)

    resources = (
        parser.script_urls + parser.iframe_urls + parser.img_urls + parser.link_urls
    )
    for raw in resources:
        absolute = _absolute(base_url, raw)
        if not absolute:
            continue
        host = urlsplit(absolute).hostname or ""
        if not host:
            continue
        domain = registrable_domain(host)
        if domain and domain != site_domain:
            third_party.add(domain)
            if raw in parser.iframe_urls:
                external_iframes += 1
        vendor = match_vendor(host)
        if vendor:
            note(vendor[0], vendor[1], domain)

    inline_text = "\n".join(parser.inline_scripts)
    for vendor, category in match_inline(inline_text):
        note(vendor, category, None)

    for form in parser.forms:
        action = _absolute(base_url, form.get("action") or "")
        if action:
            action_host = urlsplit(action).hostname or ""
            if registrable_domain(action_host) not in ("", site_domain):
                form["external"] = True

    meta_external = False
    if parser.meta_refresh:
        match = __import__("re").search(r"url\s*=\s*(.+)", parser.meta_refresh, __import__("re").I)
        if match:
            target = _absolute(base_url, match.group(1).strip(" '\""))
            if target:
                hop_host = urlsplit(target).hostname or ""
                meta_external = registrable_domain(hop_host) not in ("", site_domain)

    obfuscation_markers = ("eval(", "atob(", "unescape(", "fromcharcode", "document.write(")
    lowered = inline_text.lower()
    obfuscated = sum(1 for marker in obfuscation_markers if marker in lowered)

    cookie_names = _cookie_headers(set_cookie_headers or [])
    tracking_cookies = [name for name in cookie_names if is_tracking_cookie(name)]

    tracker_list = []
    for entry in trackers.values():
        tracker_list.append(
            {
                "vendor": entry["vendor"],
                "category": entry["category"],
                "domain": sorted(entry["domains"])[0] if entry["domains"] else None,
                "hits": entry["hits"],
            }
        )
    tracker_list.sort(key=lambda item: (item["category"], item["vendor"].lower()))

    counted = [t for t in tracker_list if t["category"] not in SKIP_TRACKING_CATEGORIES]
    password_forms = sum(1 for form in parser.forms if form.get("password"))

    return {
        "title": " ".join(part.strip() for part in parser.title_parts).strip()[:160],
        "trackers": tracker_list,
        "tracker_count": len(counted),
        "monitoring_count": len(tracker_list) - len(counted),
        "advertising_count": sum(1 for t in tracker_list if t["category"] == "Advertising"),
        "third_party_domains": len(third_party),
        "third_party_hosts": sorted(third_party)[:25],
        "cookies": {
            "total": len(cookie_names),
            "tracking": len(tracking_cookies),
            "tracking_names": sorted(set(tracking_cookies))[:12],
        },
        "password_forms": password_forms,
        "external_password_form": any(
            form.get("password") and form.get("external") for form in parser.forms
        ),
        "meta_refresh_external": meta_external,
        "external_iframes": external_iframes,
        "obfuscated_js": obfuscated,
        "script_count": len(parser.script_urls) + len(parser.inline_scripts),
    }


def _human_error(error: Exception) -> str:
    name = type(error).__name__
    text = str(error).lower()
    if "certificate" in text or "ssl" in text:
        return "TLS certificate could not be verified"
    if "name or service not known" in text or "getaddrinfo" in text or "nodename" in text:
        return "Host could not be resolved"
    if "timed out" in text or name in {"ConnectTimeout", "ReadTimeout", "PoolTimeout"}:
        return "Site did not respond in time"
    if "too many redirects" in text:
        return "Too many redirects"
    return "Could not connect to the site"


def _blocked_reason(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "Malformed URL"
    if parts.scheme.lower() not in {"http", "https"}:
        return "Only http and https URLs are fetched"
    if not host:
        return "URL has no hostname"
    if port not in ALLOWED_PORTS:
        return "Only standard web ports are fetched"
    try:
        resolve_public_addresses(host)
    except ValueError as error:
        return str(error)
    return None


def skipped_report(reason: str) -> dict:
    return {
        "attempted": False,
        "fetched": False,
        "blocked": False,
        "error": reason,
        "status": None,
        "final_url": None,
        "final_host": None,
        "https": None,
        "tls_valid": None,
        "redirects": [],
        "cross_domain_redirect": False,
        "content_type": None,
        "elapsed_ms": 0,
        "title": "",
        "trackers": [],
        "tracker_count": 0,
        "monitoring_count": 0,
        "advertising_count": 0,
        "third_party_domains": 0,
        "third_party_hosts": [],
        "cookies": {"total": 0, "tracking": 0, "tracking_names": []},
        "password_forms": 0,
        "external_password_form": False,
        "meta_refresh_external": False,
        "external_iframes": 0,
        "obfuscated_js": 0,
        "script_count": 0,
    }


def inspect_site(
    url: str,
    *,
    timeout: float = 6.0,
    max_redirects: int = 5,
    max_bytes: int = 600_000,
) -> dict:
    """Fetch the page once and report its trackers and obvious red flags."""
    report = skipped_report("")
    report["attempted"] = True
    started = time.perf_counter()
    current = url
    hops: list[dict] = []
    original_host = urlsplit(url).hostname or ""

    try:
        with httpx.Client(
            verify=True,
            timeout=httpx.Timeout(timeout, connect=4.0),
            follow_redirects=False,
            headers=BROWSER_HEADERS,
        ) as client:
            for _ in range(max_redirects + 1):
                reason = _blocked_reason(current)
                if reason:
                    report["blocked"] = "private" in reason or "standard web ports" in reason
                    report["error"] = reason
                    break
                with client.stream("GET", current) as response:
                    location = response.headers.get("location")
                    if response.status_code in REDIRECT_CODES and location:
                        target = urljoin(str(response.url), location)
                        hops.append(
                            {
                                "from": str(response.url),
                                "to": target,
                                "status": response.status_code,
                            }
                        )
                        current = target
                        continue

                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) >= max_bytes:
                            break

                    final_url = str(response.url)
                    final_host = urlsplit(final_url).hostname or ""
                    content_type = response.headers.get("content-type", "")
                    report.update(
                        fetched=True,
                        status=response.status_code,
                        final_url=final_url,
                        final_host=final_host,
                        https=response.url.scheme == "https",
                        content_type=content_type.split(";")[0].strip() or None,
                    )
                    report["tls_valid"] = True if report["https"] else None

                    if "html" in content_type.lower():
                        text = body.decode(response.encoding or "utf-8", errors="replace")
                        report.update(
                            scan_html(
                                final_url,
                                text,
                                response.headers.get_list("set-cookie"),
                            )
                        )
                    break
            else:
                report["error"] = "Too many redirects"
    except httpx.HTTPError as error:
        report["error"] = _human_error(error)
    except Exception as error:  # never let inspection break a scan
        report["error"] = _human_error(error)

    final_domain = registrable_domain(urlsplit(current).hostname)
    original_domain = registrable_domain(original_host)
    report["redirects"] = hops
    report["cross_domain_redirect"] = bool(
        hops and final_domain and final_domain != original_domain
    )
    report["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
    return report
