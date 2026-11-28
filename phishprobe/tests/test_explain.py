"""Tests for on-demand AI Security Explanation and TTS integration."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PHISHPROBE_LIVE", "0")

from phishprobe import explainer  # noqa: E402
from phishprobe.backend import main as backend  # noqa: E402
from phishprobe.siteintel import skipped_report  # noqa: E402

client = TestClient(backend.app)


def _valid_groq_explanation() -> dict:
    return {
        "summary": "This URL was flagged based on structural and domain signals.",
        "risk_reason": "The combined rule checks and ML score placed it in this category.",
        "rule_analysis": "Domain reputation and lexical checks were evaluated.",
        "ml_analysis": "The 15-feature Random Forest contributes at most 25 points.",
        "important_observations": [
            "Observed domain reputation and URL structure.",
            "Live inspection status was recorded accurately.",
        ],
        "user_recommendations": [
            "Verify the exact domain before entering any credentials.",
            "Navigate via a trusted bookmark instead of clicking unknown links.",
        ],
        "limitations": "This is a screening signal and cannot guarantee safety.",
    }


_VALID_JSON = json.dumps(_valid_groq_explanation())


class _MockResponse:
    def __init__(self, status_code: int, payload: dict | None = None, content: bytes = b"") -> None:
        self.status_code = status_code
        self._payload = payload
        self.content = content

    def json(self) -> dict:
        if self._payload is None:
            raise ValueError("No JSON payload")
        return self._payload


def _patch_httpx(monkeypatch, handler):
    class _MockClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def post(self, url, headers=None, json=None):
            return handler(url, headers=headers, json=json)

    monkeypatch.setattr(explainer.httpx, "Client", _MockClient)


@pytest.fixture(autouse=True)
def _clear_stores():
    backend.SCAN_STORE.clear()
    backend.EXPLANATION_CACHE.clear()
    backend._RATE_BUCKETS.clear()
    yield


def test_scan_never_calls_groq(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key-never-called")

    def fail_if_called(*args, **kwargs):
        raise AssertionError("Groq must not be called automatically during /api/scan")

    _patch_httpx(monkeypatch, fail_if_called)

    resp = client.post("/api/scan", json={"url": "https://www.google.com/"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"]
    assert body["scan_type"] == "url"


def test_explain_requires_valid_scan_id(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    resp = client.post("/api/explain", json={"scan_id": "nonexistent", "scan_type": "url"})
    assert resp.status_code == 404


def test_explain_missing_api_key_graceful_and_scan_intact(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    scan_resp = client.post("/api/scan", json={"url": "https://example.com/login"})
    assert scan_resp.status_code == 200
    scan_id = scan_resp.json()["scan_id"]

    explain_resp = client.post("/api/explain", json={"scan_id": scan_id, "scan_type": "url"})
    assert explain_resp.status_code == 503
    assert "GROQ_API_KEY" in explain_resp.json()["detail"]


@pytest.mark.parametrize(
    "input_text, expected_type",
    [
        ("https://www.google.com/", "url"),
        ("https://unknown-shop.example/promo?ref=1", "url"),
        ("https://paypal-secure-login.example.com/verify?id=838291", "url"),
        ("URGENT! Verify your account at https://paypal-secure-login.example.com/verify?id=1", "message"),
    ],
)
def test_explain_workflow_across_url_and_message_scenarios(monkeypatch, input_text, expected_type):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    def ok_handler(url, headers=None, json=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["body"] = json
        return _MockResponse(
            200,
            {
                "model": "llama-3.3-70b-versatile",
                "choices": [{"message": {"content": json_lib_dumps(_valid_groq_explanation())}}],
            },
        )

    import json as json_lib

    json_lib_dumps = json_lib.dumps
    _patch_httpx(monkeypatch, ok_handler)

    scan_resp = client.post("/api/scan", json={"url": input_text})
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["scan_type"] == expected_type

    exp_resp = client.post(
        "/api/explain",
        json={"scan_id": scan_data["scan_id"], "scan_type": expected_type, "language": "en"},
    )
    assert exp_resp.status_code == 200
    body = exp_resp.json()
    assert body["status"] == "success"
    assert body["provider"] == "groq"
    assert body["scan_type"] == expected_type
    assert body["cached"] is False
    assert set(body["explanation"]) == {
        "summary",
        "risk_reason",
        "rule_analysis",
        "ml_analysis",
        "important_observations",
        "user_recommendations",
        "limitations",
    }
    # Verify untrusted data delimiter and prompt-injection protection
    user_msg = captured["body"]["messages"][1]["content"]
    assert "<untrusted_scan_data>" in user_msg
    assert "</untrusted_scan_data>" in user_msg


def test_explain_cache_and_explicit_regenerate(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    calls = {"count": 0}

    def counting_handler(url, headers=None, json=None):
        calls["count"] += 1
        return _MockResponse(
            200,
            {
                "model": "llama-3.3-70b-versatile",
                "choices": [{"message": {"content": _VALID_JSON}}],
            },
        )

    _patch_httpx(monkeypatch, counting_handler)
    scan_id = client.post("/api/scan", json={"url": "https://example.com/"}).json()["scan_id"]

    first = client.post("/api/explain", json={"scan_id": scan_id})
    assert first.status_code == 200
    assert first.json()["cached"] is False
    assert calls["count"] == 1

    second = client.post("/api/explain", json={"scan_id": scan_id, "regenerate": False})
    assert second.status_code == 200
    assert second.json()["cached"] is True
    assert calls["count"] == 1

    third = client.post("/api/explain", json={"scan_id": scan_id, "regenerate": True})
    assert third.status_code == 200
    assert third.json()["cached"] is False
    assert calls["count"] == 2


def test_explain_handles_timeout_rate_limit_and_malformed_json(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    scan_id = client.post("/api/scan", json={"url": "https://example.com/"}).json()["scan_id"]

    def timeout_handler(url, headers=None, json=None):
        raise httpx.ReadTimeout("timed out")

    _patch_httpx(monkeypatch, timeout_handler)
    assert client.post("/api/explain", json={"scan_id": scan_id}).status_code == 504

    def ratelimit_handler(url, headers=None, json=None):
        return _MockResponse(429, {"error": {"message": "rate limit"}})

    _patch_httpx(monkeypatch, ratelimit_handler)
    assert client.post("/api/explain", json={"scan_id": scan_id}).status_code == 429

    def malformed_handler(url, headers=None, json=None):
        return _MockResponse(
            200,
            {"choices": [{"message": {"content": "{not valid json"}}]},
        )

    _patch_httpx(monkeypatch, malformed_handler)
    assert client.post("/api/explain", json={"scan_id": scan_id}).status_code == 502


def test_build_analysis_payload_edge_cases_and_redaction():
    redacted = explainer.redact_url("https://alice:s3cr3t@example.com/auth?token=abc123&page=home&password=xyz")
    assert "alice" not in redacted
    assert "s3cr3t" not in redacted
    assert "abc123" not in redacted
    assert "xyz" not in redacted
    assert "page=home" in redacted

    # Zero ML contribution + blocked inspection
    blocked_site = skipped_report("Blocked by WAF (HTTP 403)")
    blocked_site["attempted"] = True
    payload = explainer.build_analysis_payload(
        {
            "url": "https://example.com/login",
            "host": "example.com",
            "lexical_score": 0.0,
            "score": 0.15,
            "level": "legitimate",
            "verdict": "Likely legitimate",
            "breakdown": [{"key": "lexical", "label": "URL structure model", "detail": "0%", "delta": 0.0}],
            "reasons": [],
            "features": {"UrlLength": 25},
            "reputation": {"registrable_domain": "example.com", "trusted": False, "brand": None},
            "site": blocked_site,
        },
        scan_type="url",
    )
    assert payload["ml_model"]["ml_risk_contribution_points"] == 0.0
    assert payload["website_inspection"]["status"] == "failed_or_blocked"
    assert "Blocked by WAF" in payload["website_inspection"]["inspection_notes"]


def test_tts_endpoint_fallback_and_success(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    resp = client.post("/api/tts", json={"text": "Hello user."})
    assert resp.status_code == 503

    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    _patch_httpx(monkeypatch, lambda url, headers=None, json=None: _MockResponse(200, content=b"RIFFWAVE"))
    ok_resp = client.post("/api/tts", json={"text": "Hello user.", "voice": "diana"})
    assert ok_resp.status_code == 200
    assert ok_resp.headers["content-type"].startswith("audio/wav")
    assert ok_resp.content == b"RIFFWAVE"


def test_frontend_contains_on_demand_controls_and_tts():
    html = (ROOT / "phishprobe" / "frontend" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "phishprobe" / "frontend" / "app.js").read_text(encoding="utf-8")

    for element_id in (
        "aiExplanationCard",
        "generateExplainBtn",
        "explainLoading",
        "explainContent",
        "ttsListenBtn",
        "ttsPauseBtn",
        "ttsResumeBtn",
        "ttsStopBtn",
        "ttsVoiceSelect",
    ):
        assert f'id="{element_id}"' in html

    # Ensure /api/explain is only called from requestExplanation, never inside analyze()
    analyze_block = js.split("async function analyze(event)", 1)[1].split("/* ---------- Session history", 1)[0]
    assert "/api/explain" not in analyze_block
    assert "requestExplanation" not in analyze_block
