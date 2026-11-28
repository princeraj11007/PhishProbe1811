"""Focused, network-free tests for the PhishProbe lookalike."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Keep the test suite offline: scans use a skipped live-inspection report
# unless a test explicitly patches the inspection function.
os.environ.setdefault("PHISHPROBE_LIVE", "0")

from phishprobe.backend import main as backend  # noqa: E402
from phishprobe.features import MODEL_FEATURE_NAMES, extract_model_features  # noqa: E402
from phishprobe.scoring import SUSPICIOUS_THRESHOLD, THRESHOLD, score_url  # noqa: E402
from phishprobe.siteintel import inspect_site, scan_html, skipped_report  # noqa: E402

client = TestClient(backend.app)


def live_report(**overrides) -> dict:
    report = skipped_report("")
    report.update(
        attempted=True,
        fetched=True,
        status=200,
        https=True,
        tls_valid=True,
        final_url="https://shop.example/",
        final_host="shop.example",
        content_type="text/html",
    )
    report.update(overrides)
    return report


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["features"] == 15
    assert body["live_inspection"] is False
    assert body["tracker_vendors"] > 40


def test_scan_returns_score_and_features():
    response = client.post("/api/scan", json={"url": "https://example.com/login"})
    assert response.status_code == 200
    body = response.json()
    assert body["host"] == "example.com"
    assert 0.0 <= body["score"] <= 1.0
    assert body["prediction"] in (0, 1)
    assert body["level"] in {"phishing", "suspicious", "legitimate"}
    assert list(body["features"]) == list(MODEL_FEATURE_NAMES)
    assert body["threshold"] == THRESHOLD == 0.6
    assert body["suspicious_threshold"] == SUSPICIOUS_THRESHOLD == 0.4
    assert body["site"]["attempted"] is False
    assert any(item["key"] == "lexical" for item in body["breakdown"])


def test_scan_adds_missing_scheme():
    response = client.post("/api/scan", json={"url": "example.com"})
    assert response.status_code == 200
    assert response.json()["url"] == "https://example.com"


def test_scan_rejects_non_http_scheme():
    response = client.post("/api/scan", json={"url": "ftp://example.com/file"})
    assert response.status_code == 400


def test_message_text_is_ignored_by_the_score():
    plain = client.post("/api/scan", json={"url": "https://example.com/login"}).json()
    message = client.post(
        "/api/scan",
        json={
            "url": "URGENT! Your account is locked, verify now: https://example.com/login "
            "— reply within 24 hours or lose access."
        },
    ).json()
    assert message["url"] == plain["url"] == "https://example.com/login"
    assert message["score"] == plain["score"]
    assert message["features"] == plain["features"]
    assert message["breakdown"] == plain["breakdown"]


@pytest.mark.parametrize(
    "message, expected",
    [
        (
            "Please verify your account: https://paypal-secure-login.example.com/verify?id=1 today",
            "https://paypal-secure-login.example.com/verify?id=1",
        ),
        ("Hey, look at www.myntra.com/offer before it ends!", "www.myntra.com/offer"),
        ("Try example.co.in for details.", "example.co.in"),
        ("See https://example.com/a. Thanks", "https://example.com/a"),
        ("(https://example.com/x)", "https://example.com/x"),
        ("https://example.com", "https://example.com"),
    ],
)
def test_link_is_extracted_from_a_message(message, expected):
    from phishprobe.urlutils import extract_url

    assert extract_url(message) == expected


def test_message_without_a_link_is_rejected():
    from phishprobe.urlutils import extract_url

    response = client.post("/api/scan", json={"url": "hello there, no links here"})
    assert response.status_code == 400
    assert "No link found" in response.json()["detail"]
    for prose in ("hello there", "sentence.Thanks", "mail me at someone@example.com please"):
        with pytest.raises(ValueError):
            extract_url(prose)


def test_scan_rejects_empty_and_error_payload():
    assert client.post("/api/scan", json={"url": ""}).status_code == 422
    response = client.post("/api/scan", json={"url": "   "})
    assert response.status_code == 400
    assert "Enter a URL" in response.json()["detail"]


def test_scan_uses_live_tracker_data(monkeypatch):
    report = live_report(
        tracker_count=40,
        third_party_domains=30,
        advertising_count=12,
        trackers=[
            {"vendor": "Google Analytics", "category": "Analytics", "domain": "google-analytics.com", "hits": 2}
        ],
        cookies={"total": 6, "tracking": 4, "tracking_names": ["_ga", "_gid"]},
    )
    monkeypatch.setattr(backend, "LIVE_INSPECTION", True)
    monkeypatch.setattr(backend, "inspect_site", lambda url, timeout=6: report)

    response = client.post("/api/scan", json={"url": "https://shop.example/"})
    assert response.status_code == 200
    body = response.json()
    assert body["site"]["tracker_count"] == 40
    assert body["site"]["fetched"] is True

    tracker_item = next(item for item in body["breakdown"] if item["key"] == "trackers")
    assert tracker_item["delta"] >= 0.26
    assert body["level"] in {"suspicious", "phishing"}


def test_analytics_shape():
    body = client.get("/api/analytics").json()
    assert body["holdout"]["test_size"] == 2000
    assert len(body["holdout"]["confusion_matrix"]) == 2
    assert len(body["feature_importance"]) == 15
    assert sum(body["class_counts"]) == 10000
    assert body["dataset_rows"] == 10000
    assert body["scoring"]["threshold"] == 0.6


def test_feature_extraction_signals():
    features = extract_model_features("http://192.0.2.10/login")
    assert features["IpAddress"] == 1
    assert features["NumDots"] == 3
    short = extract_model_features("https://bit.ly/abc123")
    assert short["TinyURL"] == 1


def test_well_known_short_urls_are_not_flagged():
    """Regression: google.com and myntra.com both scored 59% on the raw model."""
    tracked = live_report(tracker_count=6, third_party_domains=9)
    for url in ("https://www.google.com/", "https://www.myntra.com/"):
        result = score_url(url, 0.594, tracked)
        assert result["score"] < SUSPICIOUS_THRESHOLD
        assert result["level"] == "legitimate"
        assert result["reputation"]["trusted"] is True


def test_trusted_domain_survives_heavy_tracking():
    """A known brand with many trackers stays below the phishing threshold."""
    heavy = live_report(tracker_count=40, third_party_domains=30, advertising_count=12)
    result = score_url("https://www.myntra.com/", 0.594, heavy)
    assert result["level"] != "phishing"
    assert result["score"] < THRESHOLD


def test_tracker_load_increases_risk_monotonically():
    scores = [
        score_url("https://unknown-shop.example/", 0.5, live_report(tracker_count=count))["score"]
        for count in (0, 5, 12, 25, 40)
    ]
    assert scores == sorted(scores)
    assert scores[-1] > scores[0]


def test_brand_impersonation_is_flagged():
    report = skipped_report("Host could not be resolved")
    result = score_url("https://paypal-secure-login.example.com/verify?id=838291", 0.59, report)
    assert result["level"] == "phishing"
    keys = {item["key"] for item in result["breakdown"]}
    assert "brand_spoof" in keys
    assert result["reputation"]["brand"] == "paypal"


def test_raw_ip_and_plain_http_raise_risk():
    result = score_url("http://192.0.2.10/secure-login", 0.87, skipped_report("blocked"))
    assert result["score"] >= THRESHOLD
    keys = {item["key"] for item in result["breakdown"]}
    assert {"ip_host", "no_https", "unreachable"} <= keys


def test_scan_html_finds_trackers_and_offsite_password_form():
    html = """
    <html><head><title>Shop</title>
      <script src="https://www.google-analytics.com/analytics.js"></script>
      <script src="//connect.facebook.net/en_US/fbevents.js"></script>
      <script>gtag('config','G-1'); fbq('init','2'); hj('trigger');</script>
      <img src="https://www.facebook.com/tr?id=123" width="1" height="1">
      <form action="https://collect.evil.example/x"><input type="password" name="p"></form>
    </head></html>
    """
    report = scan_html(
        "https://shop.example/",
        html,
        ["_ga=GA1.2.3; Path=/", "_gid=GA1.2.4; Path=/", "session=abc; Path=/"],
    )
    vendors = {tracker["vendor"] for tracker in report["trackers"]}
    assert {"Google Analytics", "Meta Pixel", "Hotjar"} <= vendors
    assert report["tracker_count"] >= 3
    assert report["password_forms"] == 1
    assert report["external_password_form"] is True
    assert report["cookies"]["tracking"] == 2
    assert report["cookies"]["total"] == 3


def test_private_addresses_are_never_fetched():
    for url in ("http://127.0.0.1/", "http://localhost/", "http://10.0.0.5/admin"):
        report = inspect_site(url)
        assert report["fetched"] is False
        assert "private or local" in report["error"]


def test_non_standard_ports_are_refused():
    report = inspect_site("http://example.com:22/")
    assert report["fetched"] is False
    assert "standard web ports" in report["error"]


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://www.google.com/", "google.com"),
        ("https://a.b.example.co.in/x", "example.co.in"),
        ("https://sub.example.com/", "example.com"),
    ],
)
def test_registrable_domains(url, expected):
    from phishprobe.urlutils import registrable_domain

    from urllib.parse import urlsplit

    assert registrable_domain(urlsplit(url).hostname) == expected
