"""Evidence-based risk scoring.

The Random Forest score is one input, not the verdict: on this dataset it gives
every short ``https://www.<name>.com/`` URL roughly 59%, which is why the raw
model flagged google.com and myntra.com. Risk is therefore built from labelled
evidence: lexical shape, domain reputation, live-site behaviour and tracker load.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from phishprobe.urlutils import is_ip, registrable_domain

THRESHOLD = 0.60
SUSPICIOUS_THRESHOLD = 0.40
BASELINE = 0.10
LEXICAL_WEIGHT = 0.25

# Well-known domains. A matching registrable domain is treated as identity
# evidence, which is what stops mega-sites being flagged for having trackers.
TRUSTED_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com",
        "wikipedia.org", "wikimedia.org", "microsoft.com", "live.com", "office.com",
        "apple.com", "icloud.com", "amazon.com", "amazon.in", "amazon.co.uk",
        "flipkart.com", "myntra.com", "ajio.com", "nykaa.com", "tatacliq.com",
        "swiggy.com", "zomato.com", "bigbasket.com", "blinkit.com", "zepto.com",
        "paytm.com", "phonepe.com", "google.co.in", "paypal.com", "stripe.com",
        "netflix.com", "primevideo.com", "hotstar.com", "spotify.com", "jio.com",
        "airtel.in", "vodafoneidea.com", "bsnl.co.in", "irctc.co.in", "sbi.co.in",
        "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
        "kotak.com", "yesbank.in", "rbi.org.in", "npci.org.in", "uidai.gov.in",
        "incometax.gov.in", "india.gov.in", "gov.in", "nic.in", "passportindia.gov.in",
        "linkedin.com", "x.com", "twitter.com", "github.com", "gitlab.com",
        "stackoverflow.com", "reddit.com", "quora.com", "medium.com", "dev.to",
        "npmjs.com", "pypi.org", "python.org", "mozilla.org", "w3schools.com",
        "geeksforgeeks.org", "leetcode.com", "hackerrank.com", "coursera.org",
        "udemy.com", "khanacademy.org", "edx.org", "nptel.ac.in", "cbse.gov.in",
        "ncert.nic.in", "iitb.ac.in", "iitd.ac.in", "iisc.ac.in",
        "bbc.com", "cnn.com", "nytimes.com", "theguardian.com", "forbes.com",
        "bloomberg.com", "reuters.com", "indianexpress.com", "thehindu.com",
        "timesofindia.indiatimes.com", "indiatimes.com", "ndtv.com", "hindustantimes.com",
        "cloudflare.com", "digitalocean.com", "vercel.com", "netlify.com",
        "dropbox.com", "slack.com", "zoom.us", "notion.so", "figma.com",
        "canva.com", "adobe.com", "autodesk.com", "salesforce.com", "oracle.com",
        "ibm.com", "intel.com", "nvidia.com", "samsung.com", "sony.com",
        "ikea.com", "ebay.com", "etsy.com", "walmart.com", "target.com",
        "bestbuy.com", "aliexpress.com", "alibaba.com", "booking.com", "airbnb.com",
        "uber.com", "olacabs.com", "makemytrip.com", "goibibo.com", "yatra.com",
        "cleartrip.com", "ixigo.com", "dmart.in", "reliance.com", "tata.com",
        "infosys.com", "tcs.com", "wipro.com", "hcltech.com", "byjus.com",
        "unacademy.com", "vedantu.com", "moneycontrol.com", "economictimes.indiatimes.com",
        "zaubacorp.com", "justdial.com", "practo.com", "1mg.com", "pharmeasy.in",
    }
)

# Brand token -> official registrable domains (in addition to "<token>.<tld>").
OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "google": {"google.com", "google.co.in", "googleapis.com", "googleusercontent.com", "gstatic.com", "goo.gl", "youtube.com", "youtu.be", "blogger.com"},
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "apple": {"apple.com", "icloud.com", "apple.co"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "bing.com", "azure.com", "msn.com", "sharepoint.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amzn.to", "primevideo.com", "audible.com"},
    "meta": {"meta.com", "facebook.com", "fb.com", "instagram.com", "whatsapp.com", "messenger.com"},
    "facebook": {"facebook.com", "fb.com", "facebook.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "netflix": {"netflix.com", "nflxext.com", "nflximg.net"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "microsoftonline": {"microsoftonline.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "adobe": {"adobe.com", "adobelogin.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbiyono.sbi"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com"},
    "icici": {"icicibank.com", "icicibank.co.in"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "flipkart": {"flipkart.com", "fkrt.it"},
    "myntra": {"myntra.com", "myntassets.com"},
    "irctc": {"irctc.co.in", "irctc.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "visa": {"visa.com"},
    "mastercard": {"mastercard.com"},
    "americanexpress": {"americanexpress.com", "amex.com"},
    "twitter": {"twitter.com", "x.com", "t.co"},
}

BRAND_TOKENS: tuple[str, ...] = tuple(sorted(OFFICIAL_DOMAINS, key=len, reverse=True))

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "top", "xyz", "click", "zip", "mov", "gq", "tk", "ml", "cf", "ga",
        "icu", "cyou", "buzz", "monster", "sbs", "rest", "cam", "surf",
        "work", "support", "bar", "quest", "lol", "uno", "cfd", "best",
        "loan", "men", "date", "review", "country", "stream", "download",
        "bid", "trade", "win", "party", "science", "faith", "accountant",
        "cricket", "racing", "webcam", "tokyo", "gdn", "mom", "boo",
    }
)

CREDENTIAL_WORDS = frozenset(
    {
        "login", "signin", "sign-in", "logon", "verify", "verification",
        "account", "secure", "security", "update", "billing", "payment",
        "password", "confirm", "authenticate", "auth", "wallet", "unlock",
        "recover", "support", "helpdesk", "invoice",
    }
)

SHORTENERS = (
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in",
    "t.ly", "s.id", "v.gd", "cli.gs", "tr.im", "bit.do", "qr.ae", "adf.ly",
)


def _brand_hit(text: str) -> str | None:
    lowered = text.lower()
    for brand in BRAND_TOKENS:
        if re.search(rf"(?:^|[^a-z0-9]){re.escape(brand)}(?:[^a-z0-9]|$)", lowered):
            return brand
    return None


def _is_official(brand: str, domain: str) -> bool:
    if not domain:
        return False
    if domain in OFFICIAL_DOMAINS.get(brand, set()):
        return True
    return domain.split(".")[0] == brand


def _tracker_points(count: int) -> tuple[float, str]:
    if count <= 2:
        return 0.0, "little third-party tracking"
    if count <= 5:
        return 0.06, "moderate tracker load"
    if count <= 9:
        return 0.13, "heavy tracker load"
    if count <= 19:
        return 0.24, "very heavy tracker load"
    if count <= 34:
        return 0.29, "extreme tracker load"
    return 0.33, "extreme tracker load"


def score_url(url: str, lexical_score: float, site: dict) -> dict:
    """Combine lexical, reputation, live and tracker evidence into one risk score."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    domain = registrable_domain(host)
    path_and_query = f"{parts.path}?{parts.query}"
    site = site or {}

    items: list[dict] = []

    def add(key: str, label: str, detail: str, delta: float) -> None:
        items.append({"key": key, "label": label, "detail": detail, "delta": round(delta, 4)})

    add("baseline", "Baseline prior", "Every URL starts with a small nonzero risk", BASELINE)
    add(
        "lexical",
        "URL structure model",
        f"Random Forest gives {lexical_score:.0%} phishing probability from 15 URL features",
        LEXICAL_WEIGHT * lexical_score,
    )

    trusted = domain in TRUSTED_DOMAINS
    if trusted:
        add("reputation", "Well-known domain", f"{domain} is on the verified-brand list", -0.30)

    fetched = bool(site.get("fetched"))
    https = site.get("https")
    scheme_https = parts.scheme.lower() == "https"
    if fetched and https and site.get("tls_valid"):
        add(
            "live_https",
            "Live HTTPS check",
            "Page loaded over HTTPS with a valid certificate",
            -0.10,
        )
    elif not scheme_https:
        add("no_https", "No HTTPS", "Link uses plain HTTP", 0.12)

    if not fetched:
        add(
            "unreachable",
            "Site not verified",
            site.get("error") or "Page could not be fetched",
            0.05,
        )

    if is_ip(host):
        add("ip_host", "IP address host", "The URL points at a raw IP instead of a domain", 0.18)

    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        add("local_host", "Local hostname", "Hostname is a local/private name", 0.15)

    if any(host == short or host.endswith("." + short) for short in SHORTENERS):
        add("shortener", "URL shortener", "Destination is hidden behind a shortener", 0.10)

    if host.startswith("xn--") or ".xn--" in host:
        add("punycode", "Punycode host", "Internationalised characters can mimic latin letters", 0.12)

    if "@" in parts.netloc:
        add("userinfo", "Credentials in URL", "Text before '@' can disguise the real host", 0.10)

    brand = _brand_hit(host)
    if brand and not _is_official(brand, domain):
        add(
            "brand_spoof",
            "Brand impersonation",
            f"Uses the '{brand}' name but is not an official {brand} domain",
            0.35,
        )
    else:
        brand = None

    path_brand = _brand_hit(path_and_query.replace("/", " "))
    if path_brand and not brand and not _is_official(path_brand, domain):
        add(
            "path_brand",
            "Brand name in path",
            f"'{path_brand}' appears in the path of an unrelated domain",
            0.08,
        )

    host_words = set(re.split(r"[^a-z]+", host))
    if not trusted and host_words & CREDENTIAL_WORDS:
        found = ", ".join(sorted(host_words & CREDENTIAL_WORDS)[:3])
        add("cred_words", "Credential wording in host", f"Hostname contains: {found}", 0.05)

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS and not trusted:
        add("tld", "High-abuse TLD", f".{tld} is over-represented in phishing", 0.06)

    if len([label for label in host.split(".") if label]) >= 5 and not trusted:
        add("subdomains", "Deep subdomain chain", "Many labels before the domain", 0.07)

    if host.count("-") >= 2 and not trusted:
        add("hyphens", "Hyphenated hostname", "Dashes are used to imitate brand names", 0.04)

    if site.get("cross_domain_redirect"):
        hops = len(site.get("redirects") or [])
        add(
            "redirect",
            "Redirect to another domain",
            f"{hops} hop(s); ends on {site.get('final_host') or 'a different host'}",
            min(0.12 + 0.02 * max(hops - 1, 0), 0.18),
        )

    if site.get("external_password_form"):
        add(
            "password_offsite",
            "Password form posts off-domain",
            "The login form submits credentials to a different domain",
            0.25,
        )

    if site.get("meta_refresh_external"):
        add("meta_refresh", "Automatic redirect", "Page immediately forwards to another domain", 0.10)

    if site.get("obfuscated_js", 0) >= 2:
        add("obfuscated", "Obfuscated scripts", "eval/atob/unescape style code on the page", 0.06)

    if site.get("external_iframes", 0) >= 3 and not trusted:
        add("iframes", "Many external iframes", "Content is embedded from several third parties", 0.04)

    tracker_count = int(site.get("tracker_count") or 0)
    tracker_points, tracker_note = _tracker_points(tracker_count)
    detail = f"{tracker_count} tracker vendor(s) detected"
    if site.get("monitoring_count"):
        detail += f", {site['monitoring_count']} monitoring service(s) excluded"
    add(
        "trackers",
        "Tracker load",
        f"{detail} — {tracker_note}" if tracker_count else "No known trackers in the page source",
        tracker_points,
    )

    third_party = int(site.get("third_party_domains") or 0)
    if third_party >= 25:
        add("third_party", "Many third-party domains", f"{third_party} external domains loaded", 0.05)
    elif third_party >= 12:
        add("third_party", "Third-party domains", f"{third_party} external domains loaded", 0.03)

    tracking_cookies = int((site.get("cookies") or {}).get("tracking") or 0)
    if tracking_cookies >= 3:
        add(
            "cookies",
            "Tracking cookies",
            f"{tracking_cookies} visitor-tracking cookie(s) set",
            0.03,
        )

    if site.get("advertising_count", 0) >= 5:
        add("adtech", "Ad-tech heavy", "Page embeds several advertising networks", 0.03)

    raw = sum(item["delta"] for item in items)
    score = min(max(raw, 0.01), 0.99)

    if score >= THRESHOLD:
        level, verdict = "phishing", "Likely phishing"
        recommendation = (
            "Do not enter credentials or payment details on this page. Reach the "
            "service through its official app or a bookmark you already trust."
        )
    elif score >= SUSPICIOUS_THRESHOLD:
        level, verdict = "suspicious", "Suspicious"
        recommendation = (
            "Treat this link as unproven. Check the exact domain, tracker load and "
            "redirects above before typing anything sensitive."
        )
    else:
        level, verdict = "legitimate", "Likely legitimate"
        recommendation = (
            "No strong structural or live signal was found. This is a screening "
            "result, not a guarantee — still confirm the domain before sharing data."
        )

    reasons = [
        f"{item['label']}: {item['detail']}"
        for item in sorted(items, key=lambda entry: entry["delta"], reverse=True)
        if item["delta"] > 0
    ][:6]

    return {
        "score": round(score, 4),
        "level": level,
        "verdict": verdict,
        "prediction": 1 if level == "phishing" else 0,
        "threshold": THRESHOLD,
        "suspicious_threshold": SUSPICIOUS_THRESHOLD,
        "breakdown": items,
        "reasons": reasons,
        "recommendation": recommendation,
        "reputation": {
            "registrable_domain": domain,
            "trusted": trusted,
            "brand": brand,
        },
    }
