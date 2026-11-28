# PhishProbe (lookalike)

A smaller, lighter take on
[`punit2911/AI-Powered-Detection-of-Malicious-Phishing-Links`](https://github.com/punit2911/AI-Powered-Detection-of-Malicious-Phishing-Links):
the same 15-feature URL pipeline and Random Forest, rebuilt as a FastAPI API with
a plain HTML/CSS/JS dashboard instead of Streamlit — plus a live pass that fetches
the page and counts the third-party trackers it loads.

![stack](https://img.shields.io/badge/FastAPI-Python%203.11%2B-1f2937) ![model](https://img.shields.io/badge/model-Random%20Forest-4f46e5) ![frontend](https://img.shields.io/badge/frontend-vanilla%20JS-0e9f77)

## What it does

1. Normalises the submitted URL (adds `https://` when the scheme is missing).
2. Scores the URL's **structure** with the 15 features the model was trained on
   (lengths, path depth, dots, digits, dashes, query size, IP host, shortener,
   random-looking token).
3. Fetches the page **once** and records what it loads: redirect chain, HTTPS and
   certificate status, third-party domains, known trackers, tracking cookies,
   off-site password forms, obfuscated scripts.
4. Combines everything into one risk score with a signed breakdown, so every
   point on the gauge has a stated reason.
5. Keeps a session-only history in the browser: hostname, verdict and score.
   Full URLs are never stored.

Forms are never submitted and no credentials are sent — the inspection is a
single GET of the page HTML.

## Why the score is not just the model

The Random Forest alone scored **59.4%** on both `https://www.google.com/` and
`https://www.myntra.com/`, so a 0.5 cut-off flagged ordinary home pages. It is
badly calibrated on short URLs and cannot tell a brand from a lookalike.

The model is therefore one input (at most 25 points) inside an evidence score:

| Evidence | Points |
|---|---|
| Baseline prior | +10 |
| URL structure model | +0 to +25 (0.25 × model probability) |
| Well-known domain (`TRUSTED_DOMAINS`, eTLD+1 match) | −30 |
| Fetched over HTTPS with a valid certificate | −10 |
| Not fetched / unreachable | +5 |
| Plain HTTP | +12 |
| Raw IP host | +18 |
| Brand name used on a non-official domain | +35 |
| Brand name in the path of another domain | +8 |
| Punycode (`xn--`) host | +12 |
| URL shortener, `@` in URL, local hostname | +10 each |
| High-abuse TLD, deep subdomains, hyphenated host, credential wording | +4 to +7 each |
| Cross-domain redirect | +12 to +18 |
| Password form posting to another domain | +25 |
| Meta-refresh or obfuscated JS | +6 to +10 |
| **Tracker load** (3–5 / 6–9 / 10–19 / 20–34 / 35+ vendors) | **+6 / +13 / +24 / +29 / +33** |
| Third-party domains ≥12 / ≥25 | +3 / +5 |
| Tracking cookies ≥3, 5+ ad networks | +3 each |

Verdict thresholds: **< 0.40** likely legitimate, **0.40–0.59** suspicious,
**≥ 0.60** likely phishing. Reputation is what stops tracker-heavy legitimate
sites being flagged: a trusted domain can carry dozens of trackers and still land
around 0.25.

Tracker detection covers 80+ vendors (Google Analytics/Ads, Meta Pixel, Hotjar,
Criteo, Taboola, Adobe, HubSpot, Mixpanel, TikTok, Clarity, …), matching
`script`/`iframe`/`img`/`link` hosts plus inline markers (`gtag(`, `fbq(`, `hj(`,
`ttq.`, …). Monitoring SDKs (Sentry, Datadog) are listed but excluded from the
tracker count.

## Fetching safely

Live inspection is a real outbound request, so it is fenced in:

- only `http`/`https`, only ports 80, 443, 8080, 8443;
- the host must resolve to a **public** address — loopback, RFC1918, link-local,
  CGNAT and IPv6 unique-local all resolve to `Refusing to fetch a private or
  local network address`;
- redirects followed manually, max 5 hops, each hop re-checked;
- 6 s total timeout, 600 KB body cap, `text/html` only for parsing;
- TLS verification stays on (a bad certificate is reported, not bypassed).

Set `PHISHPROBE_LIVE=0` to disable fetching entirely (the API then returns
`site.attempted = false` and scores structure + reputation only), and
`PHISHPROBE_FETCH_TIMEOUT` to change the timeout.

## Features carried over from the original

- 15-feature extractor in the original order (`features.py`).
- `MinMaxScaler` + `RandomForestClassifier(n_estimators=100, random_state=42)`
  trained on `dataset_2.csv` with an 80/20 split.
- Score gauge and verdict card.
- Global Random Forest feature importance.
- Expandable table of all 15 model inputs.
- Session analytics: counts, average score, verdict donut, recent scans, clear.
- Model insights: static showcase figures from the original study, separately
  measured holdout accuracy / precision / recall / F1, confusion matrix and class
  balance.
- Retraining script that writes both the pipeline and its real metrics.

## Differences from the original

- **UI:** light, single-page layout with inline SVG/CSS charts instead of the
  dark Streamlit dashboard; three anchored sections instead of tabs and a
  sidebar.
- **Transport:** FastAPI serves the dashboard and a JSON API.
- **Model artifact:** trained locally with the installed scikit-learn instead of
  loading the checked-in `model.pkl`, which is pinned to an older version.
  Metrics come from `model/metrics.json`, written by this training run (accuracy
  0.8125 on the fixed holdout split), not copied from the paper.
- **Scoring:** the paper's single Random Forest threshold is replaced by the
  evidence score above; the model stays visible in the breakdown.
- **Live inspection:** the page is fetched to count trackers, which the original
  explicitly avoided.

## Project layout

```
phishprobe/
├── backend/main.py        FastAPI app: /api/scan, /api/analytics, /api/health
├── frontend/              index.html, style.css, app.js
├── features.py            15-feature extractor
├── scoring.py             reputation, brands, evidence weights, verdict tiers
├── siteintel.py           SSRF-guarded fetch + HTML/cookie parsing
├── trackers.py            tracker vendor catalogue, inline markers, cookie names
├── urlutils.py            registrable domain + public-address resolution
├── train_model.py         trains the pipeline and writes metrics.json
├── data/dataset_2.csv     10,000 labelled URLs (from the original repo)
├── model/                 model.pkl + metrics.json (generated)
└── tests/test_app.py      API, scoring, parser and fetch-guard tests (offline)
```

## Setup

From the repository root (the parent of `phishprobe/`):

```bash
python -m venv .venv
source .venv/Scripts/activate      # Windows
pip install -r phishprobe/requirements.txt

python -m phishprobe.train_model   # writes phishprobe/model/*
python -m uvicorn phishprobe.backend.main:app --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001/>.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness, model description, live-inspection flag, tracker count |
| POST | `/api/scan` | `{"url": "https://example.com/login"}` or a whole message → score, level, breakdown, site report, features |
| GET | `/api/analytics` | Holdout metrics, confusion matrix, class counts, feature importance, scoring weights |

The `url` field also accepts a full pasted message (email, SMS, DM). The first
link in it is extracted and analyzed; the surrounding prose is discarded and
never reaches the model, the reputation lookup or the fetch, so it cannot change
the score. A message with no link returns HTTP 400.

`/api/scan` returns `score`, `level` (`phishing` / `suspicious` /
`legitimate`), `verdict`, `lexical_score`, `breakdown[]` (label, detail, signed
delta), `reasons[]`, `site` (status, redirects, trackers, cookies, errors) and
the 15 raw `features`.

```bash
curl -s -X POST http://127.0.0.1:8001/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://www.google.com/"}'
```

## Tests

```bash
.venv/Scripts/python.exe -m pytest phishprobe/tests -q
```

19 tests, all offline: they cover the API shape, the false-positive regression
(google/myntra staying below the suspicious threshold), tracker-load monotonicity,
brand impersonation, raw-IP/HTTP escalation, tracker parsing from sample HTML, and
the private-address / non-standard-port fetch guard.

## Limitations

- Only the page's HTML is fetched. Trackers injected by JavaScript after load are
  not counted, so SPA sites can look tracker-free.
- Sites that block automated requests (timeouts, 403 bots) report "not fetched";
  they are scored without live signals.
- A tracker-heavy page is suspicious, not automatically malicious: most of the
  legitimate web is tracker-heavy, so tracker count is capped at +33 points.
- The brand list and trusted-domain list are finite; a lookalike of a brand not on
  the list relies on the structural model alone.
- The classifier is a research model on a fixed dataset; scores are not calibrated
  probabilities and a legitimate verdict is not a guarantee.

## Credits

Dataset, feature definitions, model configuration and the original dashboard come
from Punit Gavali's PhishProbe project (MIT licensed). This version is an
independent UI, serving layer and scoring pipeline built for learning purposes.
