"""
Pure-Python Dalvik DEX binary string-table parser & APK Signing Certificate inspector.

Zero third-party dependencies — runs natively inside AWS Lambda Python 3.12
without ever executing DEX bytecode or extracting files to disk.

Detects real-world 2025-2026 Indian WhatsApp APK scam techniques:
  1. Telegram Bot API & Firebase Realtime DB OTP exfiltration
  2. Direct targeting of Indian UPI apps (PhonePe, GPay, Paytm, BHIM, YONO SBI)
  3. Silent SMS hijack & Accessibility auto-tap APIs
  4. Dynamic second-stage malware loading (DexClassLoader)
  5. Unsigned or debug/placeholder APK signing certificates (META-INF/*.RSA)
"""

from __future__ import annotations

import re
import struct
import zipfile
from typing import Any

DEX_MAGIC_RE = re.compile(rb"^dex\n0(?:3[5-9]|4[01])\x00")
MAX_DEX_STRINGS = 30_000

TELEGRAM_BOT_RE = re.compile(r"api\.telegram\.org/bot[0-9A-Za-z:_-]*", re.IGNORECASE)
FIREBASE_DB_RE = re.compile(r"[a-z0-9-]+\.firebaseio\.com", re.IGNORECASE)

# High-signal spyware / banking-trojan Android API signatures found in DEX string pools
SUSPICIOUS_API_SIGNATURES: list[tuple[str, str, str, int]] = [
    (
        "SmsManager",
        "Silent SMS Transmission API",
        "Uses Android's SmsManager API to send/intercept SMS directly from background code.",
        10,
    ),
    (
        "sendTextMessage",
        "Background SMS Sending Call",
        "Calls sendTextMessage() to silently forward OTPs or send paid scam SMS.",
        12,
    ),
    (
        "createFromPdu",
        "Raw Incoming SMS PDU Parser",
        "Parses raw cellular SMS packets directly to capture bank OTPs before notification.",
        12,
    ),
    (
        "content://sms",
        "Direct SMS Inbox Database Query",
        "Reads Android's internal SMS database (content://sms) to dump past bank alerts.",
        12,
    ),
    (
        "performGlobalAction",
        "Automated Screen Tap / Gesture Hijack",
        "Accessibility API that presses buttons (e.g., Approve/Pay/Back) automatically.",
        15,
    ),
    (
        "AccessibilityNodeInfo",
        "Live Screen Text Scraper",
        "Reads text fields directly off your phone screen (UPI PINs, balances, OTPs).",
        12,
    ),
    (
        "DexClassLoader",
        "Hidden Second-Stage Malware Loader",
        "Dynamically loads encrypted code at runtime to evade antivirus checks.",
        15,
    ),
    (
        "DeviceAdminReceiver",
        "Anti-Uninstall Device Admin Lock",
        "Locks Device Administrator rights so victims cannot easily uninstall the scam app.",
        14,
    ),
]

# Major Indian UPI & banking app package identifiers frequently targeted by overlay trojans
INDIAN_UPI_TARGETS: dict[str, str] = {
    "com.phonepe.app": "PhonePe",
    "com.google.android.apps.nbu.paisa.user": "Google Pay (GPay)",
    "net.one97.paytm": "Paytm",
    "in.org.npci.upiapp": "BHIM UPI",
    "com.sbi.lotusintouch": "YONO SBI",
    "com.sbi.SBIFreedomPlus": "YONO Lite SBI",
    "com.csam.icici.bank.imobile": "ICICI iMobile",
    "com.snapwork.hdfc": "HDFC Bank",
    "com.axis.mobile": "Axis Mobile",
}

ASN1_PRINTABLE_RE = re.compile(rb"[A-Za-z0-9 .,_@:/-]{3,80}")


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    """Read an unsigned LEB128 integer from DEX string_data_item."""
    result = 0
    shift = 0
    limit = min(pos + 5, len(data))
    while pos < limit:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def parse_dex_strings(dex_bytes: bytes) -> dict[str, Any]:
    """
    Parse a Dalvik Executable (classes.dex) binary header and string_ids table.
    Falls back gracefully to ASCII string harvesting if the DEX is truncated/synthetic.
    """
    info: dict[str, Any] = {
        "valid_dex_header": False,
        "dex_version": "",
        "string_count": 0,
        "strings": [],
    }

    if len(dex_bytes) >= 112 and DEX_MAGIC_RE.match(dex_bytes[:8]):
        dex_ver = dex_bytes[4:7].decode("ascii", errors="ignore")
        string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)

        if 0 < string_ids_size <= 500_000 and 112 <= string_ids_off < len(dex_bytes):
            info["valid_dex_header"] = True
            info["dex_version"] = dex_ver
            count = min(string_ids_size, MAX_DEX_STRINGS)
            strings: list[str] = []

            for i in range(count):
                id_pos = string_ids_off + i * 4
                if id_pos + 4 > len(dex_bytes):
                    break
                data_off = struct.unpack_from("<I", dex_bytes, id_pos)[0]
                if data_off >= len(dex_bytes):
                    continue
                _utf16_len, str_start = _read_uleb128(dex_bytes, data_off)
                null_pos = dex_bytes.find(b"\x00", str_start, min(str_start + 512, len(dex_bytes)))
                if null_pos == -1:
                    continue
                s = dex_bytes[str_start:null_pos].decode("utf-8", errors="ignore")
                if s:
                    strings.append(s)

            info["string_count"] = len(strings)
            info["strings"] = strings
            return info

    # Fallback for non-standard/partial DEX payloads
    fallback_strings = [
        m.decode("ascii", errors="ignore")
        for m in re.findall(rb"[ -~]{5,200}", dex_bytes[:1_000_000])
    ]
    info["string_count"] = len(fallback_strings)
    info["strings"] = fallback_strings[:MAX_DEX_STRINGS]
    return info


def analyze_dex_payload(dex_bytes: bytes) -> dict[str, Any]:
    """Analyze DEX strings for Indian UPI trojan APIs, Telegram/Firebase C2, and UPI targets."""
    parsed = parse_dex_strings(dex_bytes)
    strings: list[str] = parsed["strings"]
    joined = "\n".join(strings)

    api_hits: list[dict[str, Any]] = []
    for token, title, detail, weight in SUSPICIOUS_API_SIGNATURES:
        if token in joined:
            api_hits.append(
                {
                    "api": token,
                    "title": title,
                    "detail": detail,
                    "weight": weight,
                }
            )

    targeted_upi_apps: list[str] = []
    for pkg, friendly in INDIAN_UPI_TARGETS.items():
        if pkg in joined:
            targeted_upi_apps.append(friendly)

    telegram_bots = sorted(set(TELEGRAM_BOT_RE.findall(joined)))[:5]
    firebase_dbs = sorted(set(FIREBASE_DB_RE.findall(joined)))[:5]

    return {
        "valid_dex_header": parsed["valid_dex_header"],
        "dex_version": parsed["dex_version"],
        "dex_string_count": parsed["string_count"],
        "api_hits": api_hits,
        "targeted_upi_apps": targeted_upi_apps,
        "telegram_bots": telegram_bots,
        "firebase_dbs": firebase_dbs,
    }


def inspect_apk_signer(zf: zipfile.ZipFile) -> dict[str, Any]:
    """
    Inspect APK signature files (`META-INF/*.RSA`, `.DSA`, `.EC`) without openssl/pip deps.
    Identifies unsigned APKs and debug/self-signed placeholder certificates commonly used by scammers.
    """
    cert_entries = [
        info
        for info in zf.infolist()
        if info.filename.upper().startswith("META-INF/")
        and info.filename.upper().endswith((".RSA", ".DSA", ".EC"))
    ]

    if not cert_entries:
        return {
            "signed": False,
            "cert_file": None,
            "is_debug_or_suspicious": True,
            "summary": "Unsigned APK (no META-INF certificate found) — genuine Play Store apps are always signed.",
            "hints": [],
        }

    cert_info = cert_entries[0]
    try:
        raw_cert = zf.open(cert_info, "r").read(65_536)
    except Exception:
        raw_cert = b""

    ascii_tokens = [
        m.decode("ascii", errors="ignore").strip()
        for m in ASN1_PRINTABLE_RE.findall(raw_cert)
    ]
    # Keep concise unique human-readable fields
    interesting = []
    for tok in ascii_tokens:
        if any(k in tok.lower() for k in ("android", "debug", "unknown", "test", "wedding", "india", "google", "cn=", "o=")):
            if tok not in interesting:
                interesting.append(tok)

    joined_lower = " ".join(ascii_tokens).lower()
    is_debug = any(
        marker in joined_lower
        for marker in ("android debug", "testkey", "cn=unknown", "debug.keystore", "unsigned", "fake")
    )

    if is_debug:
        summary = f"Signed with a suspicious debug/placeholder certificate ({cert_info.filename}) — typical of sideloaded scam APKs."
    else:
        summary = f"Contains APK signing block ({cert_info.filename}). Verify publisher identity before trusting."

    return {
        "signed": True,
        "cert_file": cert_info.filename,
        "is_debug_or_suspicious": is_debug,
        "summary": summary,
        "hints": interesting[:6],
    }
