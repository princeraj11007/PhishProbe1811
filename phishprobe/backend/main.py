"""PhishProbe API: Random Forest URL screening plus live site inspection."""
from __future__ import annotations

import json
import os
import pickle
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from phishprobe.features import FEATURE_LABELS, MODEL_FEATURE_NAMES, extract_model_features
from phishprobe.scoring import (
    SUSPICIOUS_THRESHOLD,
    THRESHOLD,
    TRUSTED_DOMAINS,
    score_url,
)
from phishprobe.siteintel import inspect_site, skipped_report
from phishprobe.trackers import TRACKER_DOMAINS
from phishprobe.urlutils import extract_url

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
MODEL_PATH = ROOT / "model" / "model.pkl"
METRICS_PATH = ROOT / "model" / "metrics.json"
DATASET_PATH = ROOT / "data" / "dataset_2.csv"

# Live inspection can be switched off with PHISHPROBE_LIVE=0.
LIVE_INSPECTION = os.getenv("PHISHPROBE_LIVE", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
FETCH_TIMEOUT = float(os.getenv("PHISHPROBE_FETCH_TIMEOUT", "6"))

# Gemini 3.0 Lite API configuration (leave GEMINI_API_KEY empty until configured).
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.0-lite").strip()

# Static figures copied from the original project's research summary. They are
# shown separately from the locally measured holdout metrics.
SHOWCASE_METRICS = [
    {"label": "Random Forest accuracy (paper)", "value": "81.25%"},
    {"label": "Stacking + Extra Trees accuracy", "value": "82.00%"},
    {"label": "Ensemble precision", "value": "81.90%"},
    {"label": "Ensemble F1 (static)", "value": "82.02%"},
]


class ScanRequest(BaseModel):
    # A bare URL or a whole pasted message; only the first link is analyzed.
    url: str = Field(min_length=1, max_length=20000)


class ExplainRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4000)
    host: str = Field(min_length=1, max_length=512)
    score: float
    level: str
    lexical_score: float = 0.0
    reasons: list[str] = Field(default_factory=list)
    breakdown: list[dict] = Field(default_factory=list)
    site: dict = Field(default_factory=dict)
    language: str = "en"
    api_key: str | None = None


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.is_file():
        raise RuntimeError("Model not found. Run: python phishprobe/train_model.py")
    with MODEL_PATH.open("rb") as model_file:
        model = pickle.load(model_file)
    if tuple(getattr(model, "feature_names_in_", ())) != MODEL_FEATURE_NAMES:
        raise RuntimeError("Model feature schema does not match features.py")
    return model


@lru_cache(maxsize=1)
def load_metrics() -> dict:
    if METRICS_PATH.is_file():
        return json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    # Recompute on demand if the metrics file is missing.
    from phishprobe.train_model import train_model

    return train_model()


def normalize_url(value: str) -> str:
    url = value.strip()
    if not url:
        raise ValueError("Enter a URL to analyze.")
    if "://" not in url:
        url = f"https://{url}"
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from error
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or any(character.isspace() for character in parsed.netloc)
    ):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    return url


app = FastAPI(title="PhishProbe", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "model": "RandomForest + MinMaxScaler",
        "features": len(MODEL_FEATURE_NAMES),
        "live_inspection": LIVE_INSPECTION,
        "tracker_vendors": len(TRACKER_DOMAINS),
    }


@app.post("/api/scan")
def scan(payload: ScanRequest) -> dict:
    try:
        # Prose around the link is dropped here: it never reaches the model,
        # the reputation lookup or the live fetch.
        url = normalize_url(extract_url(payload.url))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    model = load_model()
    features = extract_model_features(url)
    frame = pd.DataFrame([features], columns=MODEL_FEATURE_NAMES)
    classes = list(model.classes_)
    probabilities = model.predict_proba(frame)[0]
    lexical_score = float(probabilities[classes.index(1)])

    site = inspect_site(url, timeout=FETCH_TIMEOUT) if LIVE_INSPECTION else skipped_report(
        "Live inspection is disabled (PHISHPROBE_LIVE=0)"
    )

    result = score_url(url, lexical_score, site)

    return {
        "url": url,
        "host": urlsplit(url).hostname or url,
        "features": features,
        "lexical_score": round(lexical_score, 4),
        "live_inspection": LIVE_INSPECTION,
        "site": site,
        **result,
    }


@app.post("/api/explain")
def explain(payload: ExplainRequest) -> dict:
    key = (payload.api_key or "").strip() or GEMINI_API_KEY
    if not key:
        return {
            "configured": False,
            "model": "Gemini 3.0 Lite",
            "model_id": GEMINI_MODEL,
            "explanation": "",
            "message": "Gemini API key is not configured yet. Set GEMINI_API_KEY in the server environment or enter it in Options.",
        }

    lang_map = {
        "en": "English",
        "hinglish": "Hinglish (Hindi written in Roman/Latin script, natural everyday style)",
        "hi": "Hindi (Devanagari script)",
    }
    target_lang = lang_map.get(payload.language, "English")

    breakdown_lines = [
        f"- {item.get('label', '')}: {round(float(item.get('delta', 0)) * 100):+d} pts ({item.get('detail', '')})"
        for item in payload.breakdown[:10]
    ]
    site_summary = (
        f"fetched={payload.site.get('fetched')}, status={payload.site.get('status')}, "
        f"https={payload.site.get('https')}, tls_valid={payload.site.get('tls_valid')}, "
        f"trackers={payload.site.get('tracker_count', 0)}, "
        f"third_party_domains={payload.site.get('third_party_domains', 0)}"
    )

    prompt = (
        f"You are a concise cybersecurity assistant inside PhishProbe.\n"
        f"Explain this URL risk scan in {target_lang} in 3-4 short bullet points and one clear final safety takeaway.\n\n"
        f"URL: {payload.url}\n"
        f"Host: {payload.host}\n"
        f"Verdict: {payload.level} ({round(payload.score * 100)}% risk)\n"
        f"URL Structure Model: {round(payload.lexical_score * 100)}%\n"
        f"Live Site: {site_summary}\n"
        f"Key Reasons: {', '.join(payload.reasons) if payload.reasons else 'None beyond baseline'}\n"
        f"Score Breakdown:\n" + "\n".join(breakdown_lines)
    )

    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    try:
        response = httpx.post(
            endpoint,
            params={"key": key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.3, "maxOutputTokens": 400},
            },
            timeout=15.0,
        )
        data = response.json()
        if response.status_code >= 400:
            err_msg = data.get("error", {}).get("message") or f"Gemini API returned HTTP {response.status_code}"
            return {
                "configured": True,
                "model": "Gemini 3.0 Lite",
                "model_id": GEMINI_MODEL,
                "explanation": "",
                "error": err_msg,
            }
        candidates = data.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
        text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
        return {
            "configured": True,
            "model": "Gemini 3.0 Lite",
            "model_id": GEMINI_MODEL,
            "explanation": text,
        }
    except Exception as exc:
        return {
            "configured": True,
            "model": "Gemini 3.0 Lite",
            "model_id": GEMINI_MODEL,
            "explanation": "",
            "error": str(exc),
        }


@app.get("/api/analytics")
def analytics() -> dict:
    metrics = load_metrics()
    data = pd.read_csv(DATASET_PATH)
    labels = data["Label"]

    return {
        "showcase": SHOWCASE_METRICS,
        "holdout": {
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
            "confusion_matrix": metrics["confusion_matrix"],
            "test_size": metrics["test_size"],
        },
        "class_counts": metrics["class_counts"],
        "dataset_rows": int(len(data)),
        "dataset_phishing": int((labels == 1).sum()),
        "dataset_legitimate": int((labels == 0).sum()),
        "features": [
            {"key": name, "label": FEATURE_LABELS[name]} for name in MODEL_FEATURE_NAMES
        ],
        "feature_importance": sorted(
            metrics["feature_importance"],
            key=lambda item: item["importance"],
            reverse=True,
        ),
        "scoring": {
            "threshold": THRESHOLD,
            "suspicious_threshold": SUSPICIOUS_THRESHOLD,
            "lexical_weight": 0.25,
            "baseline": 0.10,
            "trusted_domains": len(TRUSTED_DOMAINS),
            "tracker_vendors": len(TRACKER_DOMAINS),
        },
    }


app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="static")
