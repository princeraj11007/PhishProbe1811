"""Catalogue of third-party trackers used by the live site inspection.

Domains are matched by suffix, so ``region1.google-analytics.com`` also matches
``google-analytics.com``. Anything not in this table is treated as a generic
third-party host, not a tracker.
"""
from __future__ import annotations

# domain -> (vendor, category)
TRACKER_DOMAINS: dict[str, tuple[str, str]] = {
    # Google
    "google-analytics.com": ("Google Analytics", "Analytics"),
    "analytics.google.com": ("Google Analytics", "Analytics"),
    "googletagmanager.com": ("Google Tag Manager", "Tag manager"),
    "doubleclick.net": ("Google DoubleClick", "Advertising"),
    "googlesyndication.com": ("Google AdSense", "Advertising"),
    "googleadservices.com": ("Google Ads", "Advertising"),
    "adservice.google.com": ("Google Ads", "Advertising"),
    "2mdn.net": ("Google Display", "Advertising"),
    "googletagservices.com": ("Google Publisher Tags", "Advertising"),
    "youtube.com": ("YouTube embed", "Social"),
    # Meta / Facebook
    "connect.facebook.net": ("Meta Pixel", "Social"),
    "facebook.com": ("Meta Pixel", "Social"),
    # Microsoft
    "clarity.ms": ("Microsoft Clarity", "Session replay"),
    "bat.bing.com": ("Microsoft Ads", "Advertising"),
    "ads.microsoft.com": ("Microsoft Ads", "Advertising"),
    # X / Twitter
    "static.ads-twitter.com": ("X Pixel", "Social"),
    "analytics.twitter.com": ("X Analytics", "Social"),
    "platform.twitter.com": ("X Embed", "Social"),
    # LinkedIn
    "snap.licdn.com": ("LinkedIn Insight", "Social"),
    "px.ads.linkedin.com": ("LinkedIn Ads", "Advertising"),
    # TikTok / Pinterest / Snap
    "analytics.tiktok.com": ("TikTok Pixel", "Social"),
    "business-api.tiktok.com": ("TikTok Events", "Social"),
    "ct.pinterest.com": ("Pinterest Tag", "Social"),
    "sc-static.net": ("Snap Pixel", "Social"),
    "tr.snapchat.com": ("Snap Pixel", "Social"),
    # Session replay / behaviour
    "hotjar.com": ("Hotjar", "Session replay"),
    "hotjar.io": ("Hotjar", "Session replay"),
    "fullstory.com": ("FullStory", "Session replay"),
    "lr-ingest.io": ("LogRocket", "Session replay"),
    "logrocket.com": ("LogRocket", "Session replay"),
    "mouseflow.com": ("Mouseflow", "Session replay"),
    "smartlook.com": ("Smartlook", "Session replay"),
    "inspectlet.com": ("Inspectlet", "Session replay"),
    "crazyegg.com": ("Crazy Egg", "Session replay"),
    # Product analytics
    "segment.com": ("Segment", "Analytics"),
    "segment.io": ("Segment", "Analytics"),
    "mixpanel.com": ("Mixpanel", "Analytics"),
    "mxpnl.com": ("Mixpanel", "Analytics"),
    "amplitude.com": ("Amplitude", "Analytics"),
    "heapanalytics.com": ("Heap", "Analytics"),
    "heap.io": ("Heap", "Analytics"),
    "quantserve.com": ("Quantcast", "Advertising"),
    "scorecardresearch.com": ("Comscore", "Analytics"),
    "mc.yandex.ru": ("Yandex Metrica", "Analytics"),
    "hm.baidu.com": ("Baidu Analytics", "Analytics"),
    "cloudflareinsights.com": ("Cloudflare Insights", "Analytics"),
    # Ad networks
    "criteo.com": ("Criteo", "Advertising"),
    "criteo.net": ("Criteo", "Advertising"),
    "taboola.com": ("Taboola", "Advertising"),
    "outbrain.com": ("Outbrain", "Advertising"),
    "amazon-adsystem.com": ("Amazon Ads", "Advertising"),
    "adsrvr.org": ("The Trade Desk", "Advertising"),
    "rubiconproject.com": ("Magnite", "Advertising"),
    "pubmatic.com": ("PubMatic", "Advertising"),
    "openx.net": ("OpenX", "Advertising"),
    "casalemedia.com": ("Index Exchange", "Advertising"),
    "adnxs.com": ("Xandr", "Advertising"),
    "demdex.net": ("Adobe Audience Manager", "Advertising"),
    "omtrdc.net": ("Adobe Analytics", "Analytics"),
    "2o7.net": ("Adobe Analytics", "Analytics"),
    "everesttech.net": ("Adobe Advertising", "Advertising"),
    # Marketing automation / CRM
    "hs-scripts.com": ("HubSpot", "Marketing"),
    "hs-analytics.net": ("HubSpot", "Marketing"),
    "hubspot.com": ("HubSpot", "Marketing"),
    "munchkin.marketo.net": ("Marketo", "Marketing"),
    "pardot.com": ("Salesforce Pardot", "Marketing"),
    "klaviyo.com": ("Klaviyo", "Marketing"),
    "braze.com": ("Braze", "Marketing"),
    "iterable.com": ("Iterable", "Marketing"),
    "onesignal.com": ("OneSignal", "Marketing"),
    "mailchimp.com": ("Mailchimp", "Marketing"),
    # Chat / support widgets
    "intercom.io": ("Intercom", "Chat"),
    "intercomcdn.com": ("Intercom", "Chat"),
    "drift.com": ("Drift", "Chat"),
    "zendesk.com": ("Zendesk", "Chat"),
    "zdassets.com": ("Zendesk", "Chat"),
    "crisp.chat": ("Crisp", "Chat"),
    "tawk.to": ("Tawk.to", "Chat"),
    # Error monitoring (counted, but not treated as advertising)
    "sentry.io": ("Sentry", "Monitoring"),
    "bugsnag.com": ("Bugsnag", "Monitoring"),
    "newrelic.com": ("New Relic", "Monitoring"),
    "datadoghq.com": ("Datadog", "Monitoring"),
}

# Marker found in inline script -> (vendor, category)
INLINE_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("_gaq.push", "Google Analytics", "Analytics"),
    ("gtag(", "Google Analytics", "Analytics"),
    ("ga('send'", "Google Analytics", "Analytics"),
    ("dataLayer.push", "Google Tag Manager", "Tag manager"),
    ("fbq(", "Meta Pixel", "Social"),
    ("hj(", "Hotjar", "Session replay"),
    ("clarity(", "Microsoft Clarity", "Session replay"),
    ("mixpanel.", "Mixpanel", "Analytics"),
    ("amplitude.", "Amplitude", "Analytics"),
    ("analytics.track(", "Segment", "Analytics"),
    ("ttq.", "TikTok Pixel", "Social"),
    ("twq(", "X Pixel", "Social"),
    ("pintrk(", "Pinterest Tag", "Social"),
    ("snaptr(", "Snap Pixel", "Social"),
    ("_linkedin_", "LinkedIn Insight", "Social"),
    ("criteo", "Criteo", "Advertising"),
    ("taboola", "Taboola", "Advertising"),
    ("outbrain", "Outbrain", "Advertising"),
    ("heapanalytics", "Heap", "Analytics"),
    ("FullStory", "FullStory", "Session replay"),
    ("LogRocket", "LogRocket", "Session replay"),
    ("_hsq", "HubSpot", "Marketing"),
    ("mktoMunchkin", "Marketo", "Marketing"),
)

# Cookie names that exist to identify a visitor.
TRACKING_COOKIES: frozenset[str] = frozenset(
    {
        "_ga", "_gid", "_gat", "_gcl_au", "_gcl_aw",
        "_fbp", "_fbc", "fr", "datr", "sb",
        "ide", "nid", "anid", "dsid", "test_cookie",
        "_hjid", "_hjfirstseen", "_hjsessionuser", "_hjabsolutesession",
        "_clck", "_clsk", "cluid",
        "_uetsid", "_uetvid", "_uetmsclkid",
        "personalization_id", "_ttp", "_tt_enable_cookie",
        "_pin_unauth", "_pinterest_ct_ua", "_scid", "sc_at",
        "__qca", "_qca", "uid", "muid", "visitor_id",
        "kla_id", "__kla_id", "ajs_anonymous_id", "ajs_user_id",
        "mp_", "amplitude_id", "_session_id",
        "muc_ads", "guest_id", "cto_bundle", "cto_bid",
    }
)

SKIP_TRACKING_CATEGORIES = frozenset({"Monitoring"})


def match_vendor(hostname: str) -> tuple[str, str] | None:
    """Return ``(vendor, category)`` for a tracker hostname, else ``None``."""
    host = (hostname or "").lower()
    if not host:
        return None
    for domain, vendor in TRACKER_DOMAINS.items():
        if "/" in domain:
            continue
        if host == domain or host.endswith("." + domain):
            return vendor
    return None


def match_inline(text: str) -> list[tuple[str, str]]:
    """Find tracker markers inside inline script/HTML text."""
    found: list[tuple[str, str]] = []
    for marker, vendor, category in INLINE_MARKERS:
        if marker in text:
            found.append((vendor, category))
    return found


def is_tracking_cookie(name: str) -> bool:
    lowered = (name or "").strip().lower()
    if not lowered:
        return False
    if lowered in TRACKING_COOKIES:
        return True
    return any(
        lowered.startswith(prefix)
        for prefix in ("_ga_", "_gcl_", "_hj", "_fb", "_uet", "_tt", "_pin", "_clck", "ajs_")
    )
