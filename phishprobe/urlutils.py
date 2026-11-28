"""Hostname helpers shared by live inspection and scoring."""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

# Public suffixes that take one extra label (co.in, ac.uk, ...). Small on
# purpose: it only needs to cover the domains this app sees in practice.
MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
        "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr",
        "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.co", "com.pe",
        "com.sg", "com.my", "com.ph", "com.vn", "co.id", "co.th",
        "com.cn", "net.cn", "org.cn", "com.hk", "com.tw", "com.tr",
        "co.za", "org.za", "co.ke", "com.ng", "com.eg", "com.sa",
        "co.ae", "com.qa", "com.kw", "com.om", "com.pk", "com.bd", "com.np",
        "co.il", "com.ua", "com.pl", "com.ru", "co.at", "or.at",
    }
)


# Common suffixes that make a bare token look like a site address. Used only
# when a message contains no explicit http(s) link.
KNOWN_TLDS: frozenset[str] = frozenset(
    set(MULTI_PART_SUFFIXES)
    | {
        "com", "net", "org", "edu", "gov", "int", "info", "biz", "name",
        "io", "ai", "app", "dev", "xyz", "online", "site", "shop", "store",
        "live", "link", "click", "top", "best", "club", "vip", "icu", "work",
        "pro", "mobi", "asia", "tech", "agency", "digital", "email", "news",
        "in", "uk", "us", "ca", "au", "de", "fr", "es", "it", "nl", "br",
        "ru", "cn", "jp", "kr", "sg", "ae", "sa", "za", "ng", "ke", "pk",
        "bd", "np", "lk", "my", "id", "th", "vn", "tr", "pl", "ch", "se",
        "no", "dk", "fi", "ie", "pt", "gr", "cz", "at", "be", "mx", "ar",
        "cl", "pe", "nz", "hk", "tw", "il", "ir", "eg", "ma", "gh", "ug",
        "tz", "eu", "me", "tv", "cc", "su",
    }
)

_SCHEME_LINK = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,;:!?)]}>\"'`\u201d\u2019\u2026"


def _trim_link(value: str) -> str:
    return value.strip().lstrip("([<\"'").rstrip(_TRAILING_PUNCTUATION)


def _looks_like_bare_link(token: str) -> bool:
    """True for a single token such as ``example.com/login`` in running text."""
    candidate = _trim_link(token)
    if not candidate or " " in candidate or "@" in candidate:
        return False
    host = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = host.split(":", 1)[0].rstrip(".")
    if "." not in host:
        return False
    tld = host.rsplit(".", 1)[-1]
    if not tld or tld != tld.lower():
        # "sentence.Thanks" is prose, not a domain.
        return False
    return host.lower().startswith("www.") or tld in KNOWN_TLDS


def extract_url(text: str) -> str:
    """Return the first link inside a pasted message; the prose is ignored."""
    message = (text or "").strip()
    if not message:
        raise ValueError("Enter a URL or paste a message that contains one.")

    match = _SCHEME_LINK.search(message)
    if match:
        return _trim_link(match.group(0))

    for token in re.split(r"\s+", message):
        if _looks_like_bare_link(token):
            return _trim_link(token)

    raise ValueError("No link found. Paste a URL or a message that contains one.")


def is_ip(hostname: str | None) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def registrable_domain(hostname: str | None) -> str:
    """Return the eTLD+1 for a hostname (``a.b.example.co.in`` -> ``example.co.in``)."""
    if not hostname:
        return ""
    host = hostname.lower().strip().strip(".")
    if is_ip(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def hostname_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve a host and refuse anything on a private, local or reserved range."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError, OSError) as error:
        raise ValueError("Host could not be resolved") from error

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ValueError("Host could not be resolved")

    for address in addresses:
        # ``is_global`` covers loopback, RFC1918, link-local, CGNAT, unspecified
        # and IPv6 unique-local, while still allowing public NAT64 addresses.
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("Refusing to fetch a private or local network address")
    return addresses
