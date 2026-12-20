"""
Static + live-intel analyzer for suspicious WhatsApp links and forwarded messages.

Uses only Python's standard library (`urllib`, `re`, `json`, `datetime`, `hashlib`)
and free, keyless public threat intelligence APIs:
  1. RDAP (`https://rdap.org/domain/<domain>`) — checks how recently the domain was registered.
  2. URLhaus (`https://urlhaus-api.abuse.ch/v1/url/`) — checks active malware URL feeds.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from core.apk_analyzer import DOUBLE_EXT_RE, detect_lure_category

URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s<>\"'()]+|(?:www\.)?[a-zA-Z0-9-]+\.(?:xyz|top|click|tk|ml|ga|cf|gq|zip|mov|icu|buzz|info|online|site|shop|app|store|live|club|in|com|org|net|co\.in)(?:/[^\s<>\"'()]*)?)",
    re.IGNORECASE,
)

IPV4_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "icu", "buzz", "loan", "work", "vip", "cfd",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy",
    "is.gd", "shorturl.at", "ow.ly", "rebrand.ly", "tiny.cc",
}

# Well-known legitimate Indian banking/gov domains & brand keywords for spoofing checks
TRUSTED_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "yonosbi.com"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "npci": ("npci.org.in",),
    "parivahan": ("parivahan.gov.in",),
    "pmkisan": ("pmkisan.gov.in",),
    "sancharsaathi": ("sancharsaathi.gov.in",),
    "indiapost": ("indiapost.gov.in",),
    "epfo": ("epfindia.gov.in",),
}

TRUSTED_SAFE_DOMAINS = (
    "gov.in",
    "nic.in",
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "paytm.com",
    "phonepe.com",
    "npci.org.in",
    "google.com",
    "github.com",
    "amazon.in",
    "aws.amazon.com",
)


def _extract_registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Handle common two-part public suffixes like .co.in, .gov.in, .org.in, .ac.in
    if parts[-1] == "in" and parts[-2] in ("co", "gov", "org", "ac", "net", "nic"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _lookup_rdap_age_days(domain: str, timeout: float = 3.0) -> dict[str, Any]:
    """Query free keyless RDAP for domain registration date."""
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "TapSafe-Hackathon-Scanner/1.0", "Accept": "application/rdap+json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(65_536).decode("utf-8", errors="ignore"))
        for event in data.get("events", []):
            if event.get("eventAction") == "registration" and event.get("eventDate"):
                raw_dt = event["eventDate"].replace("Z", "+00:00")
                reg_dt = datetime.datetime.fromisoformat(raw_dt)
                now = datetime.datetime.now(datetime.timezone.utc)
                if reg_dt.tzinfo is None:
                    reg_dt = reg_dt.replace(tzinfo=datetime.timezone.utc)
                age_days = max(0, (now - reg_dt).days)
                return {
                    "checked": True,
                    "registration_date": event["eventDate"][:10],
                    "age_days": age_days,
                }
        return {"checked": True, "registration_date": None, "age_days": None}
    except Exception:
        return {"checked": False, "registration_date": None, "age_days": None}


def _lookup_urlhaus(target_url: str, timeout: float = 3.0) -> dict[str, Any]:
    """Query free keyless abuse.ch URLhaus API for active malware listings."""
    payload = urllib.parse.urlencode({"url": target_url}).encode("utf-8")
    req = urllib.request.Request(
        "https://urlhaus-api.abuse.ch/v1/url/",
        data=payload,
        headers={"User-Agent": "TapSafe-Hackathon-Scanner/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(32_768).decode("utf-8", errors="ignore"))
        listed = data.get("query_status") == "ok"
        return {
            "checked": True,
            "listed": listed,
            "threat": data.get("threat") if listed else None,
            "tags": data.get("tags") or [] if listed else [],
        }
    except Exception:
        return {"checked": False, "listed": False, "threat": None, "tags": []}


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for raw in URL_EXTRACT_RE.findall(text or ""):
        cleaned = raw.rstrip(".,;:!?)>\"'")
        if not cleaned.lower().startswith(("http://", "https://")):
            cleaned = "http://" + cleaned
        if cleaned not in urls:
            urls.append(cleaned)
    return urls


def analyze_url_or_message(text: str, live_lookup: bool = True) -> dict[str, Any]:
    """
    Analyze a pasted URL or full WhatsApp message.
    Returns the same unified report schema used by apk_analyzer.py.
    """
    raw_text = (text or "").strip()
    sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    lure_category = detect_lure_category(raw_text)
    urls = extract_urls(raw_text)

    flags: list[dict[str, str]] = []
    score = 0
    intel: dict[str, Any] = {"rdap": None, "urlhaus": None}
    primary_url = urls[0] if urls else ""
    host = ""
    registrable_domain = ""

    if not urls:
        # Still inspect urgent scam text patterns even without a link
        if lure_category != "general_file":
            score += 20
            flags.append(
                {
                    "code": "SOCIAL_ENGINEERING_TEXT",
                    "severity": "medium",
                    "title": "Common Scam Message Theme",
                    "detail": (
                        f"No clickable link was found, but the message matches '{lure_category.replace('_', ' ')}' "
                        "social-engineering wording. Never share OTPs or install files from unknown senders."
                    ),
                }
            )
    else:
        parsed = urllib.parse.urlparse(primary_url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        registrable_domain = _extract_registrable_domain(host) if host else ""

        # 1. Direct APK download link or double extension in URL path
        if DOUBLE_EXT_RE.search(path):
            score += 45
            flags.append(
                {
                    "code": "URL_DOUBLE_EXT_APK",
                    "severity": "critical",
                    "title": "Disguised Android App (.pdf.apk) Link",
                    "detail": f"The link directly downloads a disguised installer ({path.rsplit('/', 1)[-1]}).",
                }
            )
        elif path.lower().endswith((".apk", ".xapk", ".exe")):
            score += 38
            flags.append(
                {
                    "code": "DIRECT_APK_LINK",
                    "severity": "critical",
                    "title": "Direct App Installer Download Link",
                    "detail": "Links pointing straight to .apk files outside Google Play are a top cause of UPI fraud.",
                }
            )

        # 2. Punycode / Homoglyph lookalike check
        if "xn--" in host or any(ord(ch) > 127 for ch in host):
            score += 32
            flags.append(
                {
                    "code": "HOMOGLYPH_DOMAIN",
                    "severity": "critical",
                    "title": "Lookalike / Punycode Spoofed Website",
                    "detail": f"The domain '{host}' uses hidden international characters to imitate a trusted brand.",
                }
            )

        # 3. Raw IP host
        if IPV4_HOST_RE.match(host):
            score += 35
            flags.append(
                {
                    "code": "RAW_IP_URL",
                    "severity": "critical",
                    "title": "Unregistered Raw IP Address Link",
                    "detail": f"Real wedding portals, banks, and government sites never host links on a raw IP ({host}).",
                }
            )

        # 4. Suspicious TLD
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            score += 20
            flags.append(
                {
                    "code": "SUSPICIOUS_TLD",
                    "severity": "high",
                    "title": f"High-Risk Domain Ending (.{tld})",
                    "detail": f"Cheap '.{tld}' domains are heavily abused by Indian festive and KYC scam campaigns.",
                }
            )

        # 5. URL shortener
        if host in URL_SHORTENERS or registrable_domain in URL_SHORTENERS:
            score += 18
            flags.append(
                {
                    "code": "SHORTENED_URL",
                    "severity": "medium",
                    "title": "Hidden Shortened Link",
                    "detail": f"'{host}' hides the real destination website. Be cautious if received in an unexpected forward.",
                }
            )

        # 6. Plain HTTP (not HTTPS)
        if parsed.scheme == "http":
            score += 10
            flags.append(
                {
                    "code": "INSECURE_HTTP",
                    "severity": "medium",
                    "title": "Unencrypted HTTP Link",
                    "detail": "This link does not even use HTTPS encryption.",
                }
            )

        # 7. Brand spoofing check (token-aware to prevent false positives on benign words like 'xaxis')
        is_trusted = any(
            host == td or host.endswith("." + td) for td in TRUSTED_SAFE_DOMAINS
        )
        host_lower = host.lower()
        path_lower = path.lower()
        if not is_trusted:
            for brand, official_domains in TRUSTED_BRAND_DOMAINS.items():
                if any(host == od or host.endswith("." + od) for od in official_domains):
                    continue
                token_re = re.compile(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])")
                host_brand_hit = (
                    bool(token_re.search(host_lower))
                    or (len(brand) >= 4 and brand in host_lower)
                    or bool(re.search(rf"(?:^|[.-]){re.escape(brand)}(?:kyc|bank|yono|card|otp|login|update|verify|alert|pay)", host_lower))
                )
                path_brand_hit = bool(token_re.search(path_lower))
                if host_brand_hit or path_brand_hit:
                    score += 35
                    flags.append(
                        {
                            "code": "BRAND_IMPERSONATION",
                            "severity": "critical",
                            "title": f"Fake '{brand.upper()}' Impersonation Website",
                            "detail": (
                                f"Mentions '{brand.upper()}' but is hosted on '{host}', "
                                f"NOT the official domain ({', '.join(official_domains)})."
                            ),
                        }
                    )
                    break

        # 8. Lure theme combined with non-trusted domain
        if lure_category != "general_file" and not is_trusted:
            score += 15
            flags.append(
                {
                    "code": "LURE_MESSAGE_LINK",
                    "severity": "high",
                    "title": "Festive / Urgent Lure Language",
                    "detail": f"Combines a '{lure_category.replace('_', ' ')}' hook with an unverified website ({host}).",
                }
            )

        # 9. Live keyless Threat Intel (RDAP + URLhaus)
        if live_lookup and host and not IPV4_HOST_RE.match(host):
            rdap = _lookup_rdap_age_days(registrable_domain)
            intel["rdap"] = rdap
            age = rdap.get("age_days")
            if age is not None:
                if age <= 30:
                    score += 25
                    flags.append(
                        {
                            "code": "NEWLY_REGISTERED_DOMAIN",
                            "severity": "high",
                            "title": f"Brand-New Website ({age} Days Old)",
                            "detail": (
                                f"RDAP records show '{registrable_domain}' was registered on "
                                f"{rdap['registration_date']} ({age} days ago) — classic burner scam domain."
                            ),
                        }
                    )
                elif age <= 90:
                    score += 10
                    flags.append(
                        {
                            "code": "RECENT_DOMAIN",
                            "severity": "medium",
                            "title": f"Recently Created Website ({age} Days Old)",
                            "detail": f"Registered on {rdap['registration_date']}. Verify before trusting.",
                        }
                    )

            urlhaus = _lookup_urlhaus(primary_url)
            intel["urlhaus"] = urlhaus
            if urlhaus.get("listed"):
                score += 50
                flags.append(
                    {
                        "code": "URLHAUS_MALWARE_HIT",
                        "severity": "critical",
                        "title": "Confirmed Malware URL (URLhaus Database)",
                        "detail": f"Flagged by abuse.ch URLhaus as active threat: {urlhaus.get('threat') or 'malware_download'}.",
                    }
                )

        if is_trusted and score == 0:
            flags.append(
                {
                    "code": "TRUSTED_OFFICIAL_DOMAIN",
                    "severity": "safe",
                    "title": "Verified Official Domain",
                    "detail": f"'{host}' belongs to a recognized official Indian government or major service domain.",
                }
            )

    risk_score = max(0, min(100, score))
    verdict = "DANGER" if risk_score >= 60 else ("SUSPICIOUS" if risk_score >= 25 else "SAFE")

    attack_chains: list[dict[str, Any]] = []
    if risk_score >= 25:
        attack_chains.append(
            {
                "step": 1,
                "stage": "Urgent WhatsApp Bait",
                "title": "Tricks You Into Tapping a Lookalike Link",
                "plain_english": (
                    f"Uses a {lure_category.replace('_', ' ')} message to rush you into clicking '{host or 'the link'}' without checking."
                ),
                "matched_permissions": [],
                "severity": "high",
            }
        )
        if any(f["code"] in ("URL_DOUBLE_EXT_APK", "DIRECT_APK_LINK", "URLHAUS_MALWARE_HIT") for f in flags):
            attack_chains.append(
                {
                    "step": 2,
                    "stage": "Silent Spyware Download",
                    "title": "Downloads a Fake Android App (.apk)",
                    "plain_english": "Tapping the link downloads an unverified Android installer that can steal bank OTPs and control your phone.",
                    "matched_permissions": [],
                    "severity": "critical",
                }
            )
        else:
            attack_chains.append(
                {
                    "step": 2,
                    "stage": "Fake Login / UPI Trap",
                    "title": "Steals Bank Credentials or UPI PIN",
                    "plain_english": "Fake pages ask for your mobile number, debit card, UPI PIN, or OTP to drain your account.",
                    "matched_permissions": [],
                    "severity": "critical" if risk_score >= 60 else "high",
                }
            )
        attack_chains.append(
            {
                "step": 3,
                "stage": "Account Drain & Spread",
                "title": "Empty Bank Balance & Scam Your Contacts",
                "plain_english": "Scammers quickly move funds via UPI/IMPS and reuse your contacts to target family members.",
                "matched_permissions": [],
                "severity": "high",
            }
        )

    if verdict == "DANGER":
        summary_en = (
            f"STOP! Do NOT click '{primary_url or 'this link'}'. "
            "It shows strong scam indicators (fake lure, spoofed website, or direct .apk malware download). "
            "Delete the message and warn your family group."
        )
        safety_actions = [
            "Do NOT tap the link or download any file from it.",
            "Never enter your UPI PIN, bank OTP, or Aadhaar/PAN details on WhatsApp links.",
            "Warn the person who sent it — their WhatsApp may be compromised.",
            "Report this link immediately on sancharsaathi.gov.in (Chakshu) or call 1930 if money was lost.",
        ]
    elif verdict == "SUSPICIOUS":
        summary_en = (
            f"Be careful with '{primary_url or 'this message'}'. "
            "It has suspicious signs — call the sender directly to verify before clicking anything."
        )
        safety_actions = [
            "Do not open links from unexpected forwards without confirming via phone call.",
            "Go directly to official apps or websites instead of tapping WhatsApp links.",
        ]
    else:
        summary_en = (
            f"No obvious scam red flags were detected for '{primary_url or 'this message'}'. "
            "Still never share OTPs or UPI PINs with anyone."
        )
        safety_actions = [
            "Looks clean based on static URL checks and threat-intel feeds.",
            "Always remember: receiving money on UPI NEVER requires entering your UPI PIN.",
        ]

    return {
        "input_type": "url",
        "filename": primary_url or raw_text[:80],
        "sha256": sha256,
        "size_bytes": len(raw_text.encode("utf-8")),
        "magic_type": "URL",
        "detected_type": "URL",
        "is_apk": False,
        "is_disguised": any(f["code"] in ("URL_DOUBLE_EXT_APK", "BRAND_IMPERSONATION", "HOMOGLYPH_DOMAIN") for f in flags),
        "valid_axml": False,
        "package_name": host,
        "dex_count": 0,
        "lure_category": lure_category,
        "risk_score": risk_score,
        "verdict": verdict,
        "permissions": [],
        "permission_details": [],
        "extracted_urls": urls,
        "intel": intel,
        "flags": flags,
        "attack_chains": attack_chains,
        "summary_en": summary_en,
        "safety_actions": safety_actions,
    }
