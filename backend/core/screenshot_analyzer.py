"""
Forensic analyzer for WhatsApp / SMS screenshots using OCR text extracted by
Amazon Rekognition (`DetectText`).

Why this matters:
- Parents rarely hunt inside `WhatsApp Documents` for an `.apk` file; instead,
  they screenshot shady WhatsApp forwards and ask family if it is real.
- This module inspects the OCR text from Amazon Rekognition for disguised `.pdf.apk`
  file bubbles, phishing URLs, remote-desktop traps (AnyDesk/TeamViewer), fake
  KYC/challan alerts, and Digital Arrest scams.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from core.apk_analyzer import DOUBLE_EXT_RE, detect_lure_category
from core.url_analyzer import analyze_url_or_message, extract_urls

APK_MENTION_RE = re.compile(
    r"([A-Za-z0-9._-]{2,80}\.(?:pdf|jpg|jpeg|png|doc|docx)\.(?:apk|xapk)|[A-Za-z0-9._-]{2,80}\.apk\b|\b\d+(?:\.\d+)?\s*(?:KB|MB)\s*[•·|-]?\s*APK\b)",
    re.IGNORECASE,
)

SCAM_SIGNAL_RULES: list[tuple[str, str, int, re.Pattern[str], str, str]] = [
    (
        "REMOTE_ACCESS_TRAP",
        "critical",
        40,
        re.compile(r"\b(anydesk|teamviewer|quicksupport|rustdesk|airdroid|share\s+screen)\b", re.IGNORECASE),
        "Remote Screen-Control App Requested",
        "Scammers ask victims to install AnyDesk/TeamViewer to watch UPI PINs and drain bank accounts.",
    ),
    (
        "DIGITAL_ARREST_SCAM",
        "critical",
        38,
        re.compile(r"\b(digital\s+arrest|mumbai\s+police|cbi\s+officer|trai\s+disconnect|customs\s+parcel|fedex\s+illegal|narcotics|arrest\s+warrant)\b", re.IGNORECASE),
        "Fake Police / Digital Arrest Threat",
        "Indian police and CBI NEVER conduct 'digital arrests' or demand money transfers over WhatsApp video calls.",
    ),
    (
        "OTP_UPI_PIN_REQUEST",
        "critical",
        35,
        re.compile(r"\b(share\s+(?:the\s+)?otp|send\s+(?:the\s+)?otp|enter\s+(?:your\s+)?upi\s*pin|approve\s+collect|scan\s+qr\s+to\s+receive)\b", re.IGNORECASE),
        "Asks for OTP or UPI PIN to Receive Money",
        "You NEVER need to enter a UPI PIN, scan a QR, or share an OTP to receive money.",
    ),
    (
        "URGENT_KYC_BLOCK",
        "high",
        25,
        re.compile(r"\b(account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen)|kyc\s+(?:pending|expired|update)|pan\s+update|sim\s+(?:blocked|deactivated)|within\s+\d+\s*(?:hours|hrs|minutes))\b", re.IGNORECASE),
        "Urgent Account-Block / KYC Panic Lure",
        "Creates artificial panic ('account blocked in 24 hours') so you click without verifying with your bank.",
    ),
    (
        "INSTALL_UNKNOWN_PROMPT",
        "high",
        22,
        re.compile(r"\b(unknown\s+sources|tap\s+to\s+install|install\s+card|download\s+(?:wedding|invitation|card|app|apk)|open\s+invitation\s+app)\b", re.IGNORECASE),
        "Prompts Victim to Install an App",
        "Genuine wedding invitations and bank notices are simple images or PDFs — never installable apps.",
    ),
]


def analyze_screenshot_ocr(
    ocr_text: str,
    filename: str = "whatsapp_screenshot.png",
    raw_bytes: bytes = b"",
    live_url_lookup: bool = True,
) -> dict[str, Any]:
    """Analyze text extracted from a WhatsApp/SMS screenshot via Amazon Rekognition."""
    clean_name = (filename or "whatsapp_screenshot.png").strip()
    text = (ocr_text or "").strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    sha256 = hashlib.sha256(raw_bytes if raw_bytes else text.encode("utf-8")).hexdigest()
    lure_category = detect_lure_category(text + " " + clean_name)

    score = 0
    flags: list[dict[str, str]] = []
    extracted_urls = extract_urls(text)
    apk_mentions = sorted(set(m.strip() for m in APK_MENTION_RE.findall(text)))

    # 1. Check for disguised .pdf.apk or .apk attachment visible in screenshot
    has_disguised_apk = False
    for mention in apk_mentions:
        if DOUBLE_EXT_RE.search(mention):
            has_disguised_apk = True
            score += 48
            flags.append(
                {
                    "code": "SCREENSHOT_DOUBLE_EXT_APK",
                    "severity": "critical",
                    "title": f"Fake Document APK Spotted in Chat ({mention})",
                    "detail": (
                        f"Amazon Rekognition OCR read '{mention}' inside the screenshot — a classic Indian WhatsApp "
                        "scam disguising an Android spyware installer as a PDF/image."
                    ),
                }
            )
            break
    if apk_mentions and not has_disguised_apk:
        score += 32
        flags.append(
            {
                "code": "SCREENSHOT_APK_ATTACHMENT",
                "severity": "critical",
                "title": f"Android App (.apk) Attachment Spotted ({apk_mentions[0]})",
                "detail": "Never install .apk files shared inside WhatsApp chats — use only Google Play Store.",
            }
        )

    # 2. Match high-confidence Indian scam patterns in screenshot text
    for code, severity, weight, pattern, title, detail in SCAM_SIGNAL_RULES:
        if pattern.search(text):
            score += weight
            flags.append(
                {
                    "code": code,
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                }
            )

    # 3. Analyze any embedded URLs discovered in the screenshot
    url_intel: dict[str, Any] = {}
    if extracted_urls:
        url_report = analyze_url_or_message(text, live_lookup=live_url_lookup)
        url_intel = url_report.get("intel") or {}
        if url_report["risk_score"] > 0:
            score += min(45, url_report["risk_score"])
            existing_codes = {f["code"] for f in flags}
            for f in url_report.get("flags", []):
                if f["code"] not in existing_codes:
                    flags.append(f)

    # 4. Festive lure without explicit APK/URL yet
    if lure_category in ("wedding_invite", "festive_gift", "banking_kyc", "govt_challan") and score == 0:
        flags.append(
            {
                "code": "SCREENSHOT_CLEAN_INVITE",
                "severity": "safe",
                "title": "No Scam Links or APK Attachments Found in Screenshot",
                "detail": "Amazon Rekognition scanned the visible text and found no disguised .apk files, fake KYC links, or OTP traps.",
            }
        )
    elif not text:
        flags.append(
            {
                "code": "NO_TEXT_DETECTED",
                "severity": "info",
                "title": "No Readable Chat Text Found",
                "detail": "Try uploading a clearer WhatsApp or SMS screenshot showing the full message and attachment name.",
            }
        )

    risk_score = max(0, min(100, score))
    verdict = "DANGER" if risk_score >= 60 else ("SUSPICIOUS" if risk_score >= 25 else "SAFE")

    # Build elder-friendly 3-step chain if risky
    attack_chains: list[dict[str, Any]] = []
    if risk_score >= 25:
        attack_chains.append(
            {
                "step": 1,
                "stage": "WhatsApp Chat Bait",
                "title": "Trustworthy Message Hides a Trap",
                "plain_english": (
                    f"The message in this screenshot uses a {lure_category.replace('_', ' ')} hook "
                    + (f"with a fake attachment ({apk_mentions[0]})" if apk_mentions else "to push you into tapping a shady link")
                    + "."
                ),
                "matched_permissions": [],
                "severity": "critical" if risk_score >= 60 else "high",
            }
        )
        attack_chains.append(
            {
                "step": 2,
                "stage": "OTP or Screen Capture",
                "title": "Steals Bank OTPs or Remote Access",
                "plain_english": (
                    "Installing the attached .apk or opening the phishing link lets scammers steal bank SMS OTPs, UPI PINs, or take remote control of your screen."
                ),
                "matched_permissions": [],
                "severity": "critical",
            }
        )
        attack_chains.append(
            {
                "step": 3,
                "stage": "Money Drain & Family Spread",
                "title": "Transfers Money & Targets Contacts",
                "plain_english": "Once inside, scammers drain UPI/bank balances within minutes and forward the exact same message to your family groups.",
                "matched_permissions": [],
                "severity": "high",
            }
        )

    if verdict == "DANGER":
        summary_en = (
            "STOP! This WhatsApp screenshot shows a high-risk scam. "
            + (
                f"It tries to trick you into installing a disguised Android app ({apk_mentions[0]}). "
                if apk_mentions
                else "It contains dangerous scam links or fraud tactics designed to steal bank OTPs and UPI money. "
            )
            + "Do NOT tap the file or link — delete the chat and warn your family group."
        )
        safety_actions = [
            "Do NOT download, open, or install anything shown in this message.",
            "Call the sender by voice — their WhatsApp account may be hacked.",
            "Warn parents and elders in the same WhatsApp group immediately.",
            "Report the scammer's number or link at sancharsaathi.gov.in (Chakshu) or call 1930 if money was lost.",
        ]
    elif verdict == "SUSPICIOUS":
        summary_en = (
            "Be careful! This screenshot contains suspicious wording or an unverified link. "
            "Call the sender directly to confirm before clicking anything."
        )
        safety_actions = [
            "Verify directly with the sender on a regular phone call.",
            "Never share OTPs, UPI PINs, or install screen-sharing apps like AnyDesk.",
        ]
    else:
        summary_en = (
            f"No obvious scam files (.apk) or dangerous links were spotted in '{clean_name}'. "
            "Still stay alert and never share OTPs or UPI PINs with anyone."
        )
        safety_actions = [
            "No disguised .apk file or phishing URL was detected in the visible text.",
            "Remember: receiving money on UPI never requires entering your PIN.",
        ]

    return {
        "input_type": "screenshot",
        "filename": clean_name,
        "sha256": sha256,
        "size_bytes": len(raw_bytes) if raw_bytes else len(text.encode("utf-8")),
        "magic_type": "IMAGE",
        "detected_type": "WHATSAPP_SCREENSHOT",
        "is_apk": False,
        "is_disguised": has_disguised_apk,
        "valid_axml": False,
        "package_name": apk_mentions[0] if apk_mentions else (extracted_urls[0] if extracted_urls else ""),
        "dex_count": 0,
        "lure_category": lure_category,
        "risk_score": risk_score,
        "verdict": verdict,
        "permissions": [],
        "permission_details": [],
        "intent_actions": [],
        "dex_analysis": {
            "valid_dex_header": False,
            "dex_version": "",
            "dex_string_count": 0,
            "api_hits": [],
            "targeted_upi_apps": [],
            "telegram_bots": [],
            "firebase_dbs": [],
        },
        "signer_info": None,
        "ocr_text": text[:2000],
        "ocr_line_count": len(lines),
        "apk_mentions": apk_mentions,
        "extracted_urls": extracted_urls,
        "intel": url_intel,
        "flags": flags,
        "attack_chains": attack_chains,
        "summary_en": summary_en,
        "safety_actions": safety_actions,
    }
