"""PhishProbe API: Random Forest URL screening plus live site inspection."""
from __future__ import annotations

from collections import OrderedDict, defaultdict
import json
import os
import pickle
from threading import Lock
import time
from typing import Literal
import uuid
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from phishprobe.explainer import ExplainerError, generate_explanation, synthesize_speech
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
PROJECT_ROOT = ROOT.parent
FRONTEND_DIR = ROOT / "frontend"
MODEL_PATH = ROOT / "model" / "model.pkl"
METRICS_PATH = ROOT / "model" / "metrics.json"
DATASET_PATH = ROOT / "data" / "dataset_2.csv"


def _load_dotenv() -> None:
    env_path = PROJECT_ROOT / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


_load_dotenv()

# Live inspection can be switched off with PHISHPROBE_LIVE=0.
LIVE_INSPECTION = os.getenv("PHISHPROBE_LIVE", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
FETCH_TIMEOUT = float(os.getenv("PHISHPROBE_FETCH_TIMEOUT", "6"))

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
    scan_id: str = Field(min_length=1, max_length=64)
    scan_type: Literal["url", "message"] = "url"
    language: Literal["en", "hinglish", "hi"] = "en"
    regenerate: bool = False


class TtsRequest(BaseModel):
    text: str = Field(min_length=1, max_length=2500)
    voice: str = Field(default="diana", max_length=32)


MAX_STORED_SCANS = 500
_STORE_LOCK = Lock()
SCAN_STORE: OrderedDict[str, dict] = OrderedDict()
EXPLANATION_CACHE: OrderedDict[tuple[str, str], dict] = OrderedDict()

RATE_LIMIT_WINDOW_SEC = 60.0
RATE_LIMIT_MAX_REQUESTS = 20
_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)


def _store_scan(scan_id: str, data: dict) -> None:
    with _STORE_LOCK:
        SCAN_STORE[scan_id] = data
        SCAN_STORE.move_to_end(scan_id)
        while len(SCAN_STORE) > MAX_STORED_SCANS:
            SCAN_STORE.popitem(last=False)


def _get_scan(scan_id: str) -> dict | None:
    with _STORE_LOCK:
        item = SCAN_STORE.get(scan_id)
        if item is not None:
            SCAN_STORE.move_to_end(scan_id)
        return item


def _check_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _STORE_LOCK:
        timestamps = [t for t in _RATE_BUCKETS[client_host] if now - t < RATE_LIMIT_WINDOW_SEC]
        if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
            _RATE_BUCKETS[client_host] = timestamps
            raise HTTPException(
                status_code=429,
                detail="Too many AI requests. Please wait a moment and try again.",
            )
        timestamps.append(now)
        _RATE_BUCKETS[client_host] = timestamps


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
        extracted = extract_url(payload.url)
        url = normalize_url(extracted)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    scan_type: Literal["url", "message"] = (
        "message" if payload.url.strip() != extracted else "url"
    )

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
    scan_id = uuid.uuid4().hex

    response_payload = {
        "scan_id": scan_id,
        "scan_type": scan_type,
        "url": url,
        "host": urlsplit(url).hostname or url,
        "features": features,
        "lexical_score": round(lexical_score, 4),
        "live_inspection": LIVE_INSPECTION,
        "site": site,
        **result,
    }
    _store_scan(scan_id, response_payload)
    return response_payload


@app.post("/api/explain")
def explain(payload: ExplainRequest, request: Request) -> dict:
    _check_rate_limit(request)
    scan_result = _get_scan(payload.scan_id)
    if scan_result is None:
        raise HTTPException(
            status_code=404,
            detail="Scan result not found or expired. Please run the scan again before generating an explanation.",
        )

    cache_key = (payload.scan_id, payload.language)
    if not payload.regenerate:
        with _STORE_LOCK:
            cached = EXPLANATION_CACHE.get(cache_key)
            if cached is not None:
                EXPLANATION_CACHE.move_to_end(cache_key)
                return {**cached, "cached": True}

    effective_type: Literal["url", "message"] = (
        scan_result.get("scan_type") or payload.scan_type
    )
    try:
        generated = generate_explanation(
            scan_result,
            scan_type=effective_type,
            language=payload.language,
        )
    except ExplainerError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error

    with _STORE_LOCK:
        EXPLANATION_CACHE[cache_key] = generated
        EXPLANATION_CACHE.move_to_end(cache_key)
        while len(EXPLANATION_CACHE) > MAX_STORED_SCANS:
            EXPLANATION_CACHE.popitem(last=False)

    return {**generated, "cached": False}


@app.post("/api/tts")
def tts(payload: TtsRequest, request: Request) -> Response:
    _check_rate_limit(request)
    try:
        audio_bytes, media_type = synthesize_speech(payload.text, voice=payload.voice)
    except ExplainerError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error
    return Response(content=audio_bytes, media_type=media_type)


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
