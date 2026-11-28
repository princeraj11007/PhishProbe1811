"""URL feature extraction, ported from the original PhishProbe project.

The 15 features and their exact order match ``dataset_2.csv`` and the trained
Random Forest pipeline. No network request is ever made.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlparse

MODEL_FEATURE_NAMES: tuple[str, ...] = (
    "PathLength",
    "UrlLength",
    "HostnameLength",
    "NumNumericChars",
    "PathLevel",
    "NumDots",
    "SubdomainLevel",
    "NumUnderscore",
    "NumDashInHostname",
    "RandomString",
    "NumDash",
    "QueryLength",
    "NumQueryComponents",
    "IpAddress",
    "TinyURL",
)

FEATURE_LABELS: dict[str, str] = {
    "PathLength": "Path length",
    "UrlLength": "Total URL length",
    "HostnameLength": "Hostname length",
    "NumNumericChars": "Numeric characters",
    "PathLevel": "Path depth",
    "NumDots": "Dots",
    "SubdomainLevel": "Hostname labels",
    "NumUnderscore": "Underscores",
    "NumDashInHostname": "Host/path dashes",
    "RandomString": "Random-looking token",
    "NumDash": "Dashes",
    "QueryLength": "Query length",
    "NumQueryComponents": "Query parameters",
    "IpAddress": "IP address host",
    "TinyURL": "Shortener pattern",
}

_SHORTENERS = (
    r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|"
    r"is\.gd|cli\.gs|yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|"
    r"su\.pr|twurl\.nl|snipurl\.com|short\.to|budurl\.com|ping\.fm|post\.ly|"
    r"just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|doiop\.com|short\.ie|"
    r"kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|lnkd\.in|db\.tt|qr\.ae|"
    r"adf\.ly|bitly\.com|cur\.lv|tinyurl\.com|ity\.im|q\.gs|po\.st|bc\.vc|"
    r"twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|"
    r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|"
    r"tweez\.me|v\.gd|link\.zip\.net"
)


def _parsed(url: str):
    return urlparse(url)


def num_dots(url: str) -> int:
    return url.count(".")


def subdomain_level(url: str) -> int:
    parsed = _parsed(url)
    if parsed.hostname:
        return len(parsed.hostname.split("."))
    return len(parsed.path.split("."))


def path_level(url: str) -> int:
    return _parsed(url).path.count("/") + 1


def url_length(url: str) -> int:
    return len(url)


def num_dash(url: str) -> int:
    return url.count("-")


def num_dash_in_hostname(url: str) -> int:
    parsed = _parsed(url)
    return parsed.netloc.count("-") + parsed.path.count("-")


def num_underscore(url: str) -> int:
    parsed = _parsed(url)
    return (
        parsed.netloc.count("_")
        + parsed.path.count("_")
        + parsed.query.count("_")
        + parsed.fragment.count("_")
    )


def num_query_components(url: str) -> int:
    return len(parse_qs(_parsed(url).query))


def num_numeric_chars(url: str) -> int:
    return sum(character.isdigit() for character in url)


def random_string(url: str) -> int:
    pattern = r"[0-9a-f]{8}[-]?([0-9a-f]{4}[-]?){3}[0-9a-f]{12}"
    return 1 if re.search(pattern, url, re.I) else 0


def tiny_url(url: str) -> int:
    return 1 if re.search(_SHORTENERS, url) else 0


def hostname_length(url: str) -> int:
    parsed = _parsed(url)
    if parsed.hostname:
        return len(parsed.hostname)
    return len(parsed.path.split("/")[0])


def path_length(url: str) -> int:
    parsed = _parsed(url)
    if parsed.hostname:
        return len(parsed.path)
    return len(parsed.path.split("/", 1)[-1]) + 1


def query_length(url: str) -> int:
    return len(_parsed(url).query)


def ip_address(url: str) -> int:
    hostname = _parsed(url).hostname
    if hostname is None:
        return 0
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return 0
    return 1


def extract_model_features(url: str) -> dict[str, int]:
    """Return the 15 ordered features used by the trained model."""
    return {
        "PathLength": path_length(url),
        "UrlLength": url_length(url),
        "HostnameLength": hostname_length(url),
        "NumNumericChars": num_numeric_chars(url),
        "PathLevel": path_level(url),
        "NumDots": num_dots(url),
        "SubdomainLevel": subdomain_level(url),
        "NumUnderscore": num_underscore(url),
        "NumDashInHostname": num_dash_in_hostname(url),
        "RandomString": random_string(url),
        "NumDash": num_dash(url),
        "QueryLength": query_length(url),
        "NumQueryComponents": num_query_components(url),
        "IpAddress": ip_address(url),
        "TinyURL": tiny_url(url),
    }
