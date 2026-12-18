"""
Static forensic analyzer for uploaded files (APKs, PDFs, images, disguised files).

Key safety guarantees:
- NEVER executes APK, DEX, or binary code.
- NEVER writes archive entries to disk (immune to Zip Slip).
- Enforces strict read caps on AndroidManifest.xml (2 MB) and classes*.dex (2 MB)
  to prevent ZIP-bomb memory exhaustion inside AWS Lambda.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any

from core.axml_parser import extract_urls_and_ips_from_dex, parse_axml_manifest
from core.dex_and_cert_parser import analyze_dex_payload, inspect_apk_signer

PDF_ACTIVE_JS_RE = re.compile(
    rb"/S\s*/JavaScript\b.{0,240}(?:/JS\s*[\(<]|/OpenAction\b)|/JS\s*\([^)]{3,}",
    re.DOTALL,
)
PDF_ACTIVE_LAUNCH_RE = re.compile(
    rb"/S\s*/Launch\b.{0,200}/F\s*[\(<]",
    re.DOTALL,
)

MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_DEX_SCAN_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_ZIP_ENTRIES = 5_000

# Dangerous Android permissions with weights & plain-English parent explanations
PERMISSION_CATALOG: dict[str, dict[str, Any]] = {
    "android.permission.RECEIVE_SMS": {
        "weight": 26,
        "severity": "critical",
        "label": "Intercept Incoming SMS / Bank OTPs",
        "plain": "Can silently read incoming bank & UPI OTP messages before you even see them.",
    },
    "android.permission.READ_SMS": {
        "weight": 24,
        "severity": "critical",
        "label": "Read All Past SMS Messages",
        "plain": "Can read your entire SMS inbox including bank alerts and verification codes.",
    },
    "android.permission.SEND_SMS": {
        "weight": 18,
        "severity": "high",
        "label": "Send SMS Silently (Paid / Scam Forwarding)",
        "plain": "Can send SMS messages from your SIM without asking, spreading scams or registering UPI.",
    },
    "android.permission.BIND_ACCESSIBILITY_SERVICE": {
        "weight": 28,
        "severity": "critical",
        "label": "Full Remote Screen Control (Accessibility)",
        "plain": "Can watch your screen (including UPI PINs) and tap buttons automatically like a remote hacker.",
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "weight": 18,
        "severity": "high",
        "label": "Draw Fake Screens Over Banking Apps",
        "plain": "Can place an invisible or fake login screen on top of PhonePe, GPay, or Paytm.",
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "weight": 18,
        "severity": "high",
        "label": "Install Additional Hidden Apps",
        "plain": "Can secretly download and push extra spyware apps onto your phone.",
    },
    "android.permission.READ_CONTACTS": {
        "weight": 12,
        "severity": "medium",
        "label": "Copy All Family & Friend Contacts",
        "plain": "Can steal every phone number in your address book to target your relatives next.",
    },
    "android.permission.CALL_PHONE": {
        "weight": 12,
        "severity": "medium",
        "label": "Place Calls / Activate Call Forwarding",
        "plain": "Can dial call-forwarding USSD codes to divert bank verification calls to scammers.",
    },
    "android.permission.PROCESS_OUTGOING_CALLS": {
        "weight": 10,
        "severity": "medium",
        "label": "Intercept Phone Calls",
        "plain": "Can monitor or redirect outgoing calls on your phone.",
    },
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "weight": 8,
        "severity": "medium",
        "label": "Auto-Restart Hidden After Reboot",
        "plain": "Starts running silently every time you restart your phone.",
    },
    "android.permission.READ_CALL_LOG": {
        "weight": 10,
        "severity": "medium",
        "label": "Read Call History",
        "plain": "Can inspect who you call and when.",
    },
    "android.permission.GET_ACCOUNTS": {
        "weight": 6,
        "severity": "low",
        "label": "Read Linked Email Accounts",
        "plain": "Can list Google and email accounts signed in on your phone.",
    },
}

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|jpg|jpeg|png|doc|docx|xls|xlsx|mp4|txt)\.(apk|xapk|apks|exe|bat|scr)$",
    re.IGNORECASE,
)

LURE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "wedding_invite",
        re.compile(
            r"(wedding|shadi|shaadi|vivah|nimantran|invite|invitation|card|biye|subho|shagun|reception|sangeet)",
            re.IGNORECASE,
        ),
    ),
    (
        "festive_gift",
        re.compile(
            r"(diwali|christmas|new[\s_-]?year|gift|bonus|cashback|voucher|prize|reward|festive|holi|eid|puja)",
            re.IGNORECASE,
        ),
    ),
    (
        "banking_kyc",
        re.compile(
            r"(kyc|sbi|hdfc|icici|axis|pnb|yono|upi|gpay|phonepe|paytm|bank|pan[\s_-]?update|aadhaar|account[\s_-]?block)",
            re.IGNORECASE,
        ),
    ),
    (
        "govt_challan",
        re.compile(
            r"(challan|rto|parivahan|pm[\s_-]?kisan|epfo|income[\s_-]?tax|electricity|bill|subsidy|traffic|fine)",
            re.IGNORECASE,
        ),
    ),
]


def detect_lure_category(text: str) -> str:
    for category, pattern in LURE_PATTERNS:
        if pattern.search(text or ""):
            return category
    return "general_file"


def detect_magic_type(file_bytes: bytes) -> str:
    if file_bytes.startswith(b"%PDF-"):
        return "PDF"
    if file_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP_ARCHIVE"
    if file_bytes.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if file_bytes[:4] == b"RIFF" and file_bytes[8:12] == b"WEBP":
        return "WEBP"
    if file_bytes.startswith(b"MZ"):
        return "WINDOWS_EXE"
    return "UNKNOWN"


def _build_attack_chains(
    permissions: list[str],
    is_disguised: bool,
    extracted_urls: list[str],
    lure_category: str,
) -> list[dict[str, Any]]:
    """
    Translate raw technical permissions into a crystal-clear, elder-friendly
    3-Step UPI Theft Chain showing HOW this file steals money.
    """
    perm_set = set(permissions)
    chains: list[dict[str, Any]] = []

    # Step 1: Entry / Deception
    if is_disguised or lure_category in ("wedding_invite", "festive_gift", "banking_kyc", "govt_challan"):
        lure_label = {
            "wedding_invite": "a wedding invitation card",
            "festive_gift": "a festive gift or cashback voucher",
            "banking_kyc": "a bank KYC or UPI update",
            "govt_challan": "a traffic challan or government notice",
        }.get(lure_category, "a harmless document")

        chains.append(
            {
                "step": 1,
                "stage": "Disguise & Entry",
                "title": f"Pretends to be {lure_label}",
                "plain_english": (
                    f"This file looks like {lure_label}, but it is actually an installable "
                    "Android app (.apk) designed to trick you into tapping 'Install'."
                ),
                "matched_permissions": [],
                "severity": "critical" if is_disguised else "high",
            }
        )

    # Step 2: OTP / Screen Hijack
    otp_perms = [
        p for p in ("android.permission.RECEIVE_SMS", "android.permission.READ_SMS") if p in perm_set
    ]
    screen_perms = [
        p
        for p in (
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        )
        if p in perm_set
    ]
    if otp_perms or screen_perms:
        detail_parts = []
        if otp_perms:
            detail_parts.append("secretly intercepts your bank & UPI SMS OTPs")
        if screen_perms:
            detail_parts.append("watches your screen or taps banking buttons without you knowing")
        chains.append(
            {
                "step": len(chains) + 1,
                "stage": "Silent OTP & UPI Hijack",
                "title": "Steals Bank OTPs & Controls Screen",
                "plain_english": "Once installed, the app " + " and ".join(detail_parts) + ".",
                "matched_permissions": otp_perms + screen_perms,
                "severity": "critical",
            }
        )

    # Step 3: Exfiltration & Family Spread
    spread_perms = [
        p
        for p in (
            "android.permission.READ_CONTACTS",
            "android.permission.SEND_SMS",
            "android.permission.CALL_PHONE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.RECEIVE_BOOT_COMPLETED",
        )
        if p in perm_set
    ]
    if spread_perms or extracted_urls:
        actions = []
        if extracted_urls:
            actions.append(
                f"sends your stolen OTPs to hidden scammer server(s) ({extracted_urls[0]})"
            )
        if "android.permission.READ_CONTACTS" in perm_set or "android.permission.SEND_SMS" in perm_set:
            actions.append("copies your contacts to forward the same fake invite to your family")
        if "android.permission.CALL_PHONE" in perm_set:
            actions.append("can divert bank verification calls")
        if "android.permission.REQUEST_INSTALL_PACKAGES" in perm_set:
            actions.append("can install extra hidden spyware")
        if "android.permission.RECEIVE_BOOT_COMPLETED" in perm_set and not actions:
            actions.append("stays active silently every time your phone restarts")

        chains.append(
            {
                "step": len(chains) + 1,
                "stage": "Money Drain & Family Spread",
                "title": "Drains Account & Targets Relatives",
                "plain_english": "Next, it " + ", and ".join(actions) + ".",
                "matched_permissions": spread_perms,
                "severity": "high",
            }
        )

    return chains


def _verdict_from_score(score: int) -> str:
    if score >= 60:
        return "DANGER"
    if score >= 25:
        return "SUSPICIOUS"
    return "SAFE"


def _join_natural(items: list[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _build_summary(
    verdict: str,
    filename: str,
    file_type: str,
    is_disguised: bool,
    permissions: list[str],
    attack_chains: list[dict[str, Any]],
) -> tuple[str, list[str]]:
    if verdict == "DANGER":
        reasons = []
        if is_disguised:
            reasons.append("it is an Android app disguised as a document")
        if any(p in permissions for p in ("android.permission.RECEIVE_SMS", "android.permission.READ_SMS")):
            reasons.append("it asks to read your SMS and bank OTPs")
        if "android.permission.BIND_ACCESSIBILITY_SERVICE" in permissions:
            reasons.append("it asks for full screen-control access")
        if "android.permission.READ_CONTACTS" in permissions:
            reasons.append("it accesses your family contacts")
        reason_text = _join_natural(reasons) if reasons else "it contains high-risk spyware indicators"
        summary = (
            f"STOP! Do NOT install or open '{filename}'. "
            f"This file is a dangerous scam because {reason_text}. "
            "Delete it from WhatsApp immediately and warn the sender their phone may be hacked."
        )
        actions = [
            "Do NOT tap 'Install' or allow 'Install from Unknown Sources'.",
            "Delete the file from WhatsApp and your Downloads folder right now.",
            "Warn your family group so parents or elders do not open it.",
            "If anyone already installed it: turn ON Airplane Mode immediately, call Cyber Helpline 1930, and report on sancharsaathi.gov.in (Chakshu).",
        ]
        return summary, actions

    if verdict == "SUSPICIOUS":
        summary = (
            f"Be careful with '{filename}' ({file_type}). "
            "It shows suspicious signs and should NOT be installed or opened unless you verify directly with the sender by a phone call."
        )
        actions = [
            "Call the sender directly before opening this file.",
            "Never install Android apps (.apk) sent over WhatsApp — use only Google Play Store.",
            "Report suspected fraud messages on sancharsaathi.gov.in (Chakshu).",
        ]
        return summary, actions

    summary = (
        f"Good news! '{filename}' looks like a genuine {file_type} document with no hidden Android app code or spyware permissions detected."
    )
    actions = [
        "No hidden app installer (.apk) was found inside this file.",
        "Still avoid entering bank PINs or OTPs on any unknown links inside documents.",
    ]
    return summary, actions


def analyze_file_bytes(file_bytes: bytes, filename: str = "uploaded_file") -> dict[str, Any]:
    """
    Run full static forensic dissection on raw file bytes in memory.
    Returns a JSON-serializable report dictionary.
    """
    clean_name = (filename or "uploaded_file").strip()
    lower_name = clean_name.lower()
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    size_bytes = len(file_bytes)
    magic_type = detect_magic_type(file_bytes)
    lure_category = detect_lure_category(clean_name)

    flags: list[dict[str, str]] = []
    score = 0
    is_apk = False
    is_disguised = False
    detected_type = magic_type
    package_name = ""
    valid_axml = False
    permissions: list[str] = []
    permission_details: list[dict[str, Any]] = []
    intent_actions: list[str] = []
    extracted_urls: list[str] = []
    dex_count = 0
    dex_analysis: dict[str, Any] = {
        "valid_dex_header": False,
        "dex_version": "",
        "dex_string_count": 0,
        "api_hits": [],
        "targeted_upi_apps": [],
        "telegram_bots": [],
        "firebase_dbs": [],
    }
    signer_info: dict[str, Any] | None = None

    # 1. Double-extension check (e.g., Wedding_Invite.pdf.apk)
    if DOUBLE_EXT_RE.search(clean_name):
        is_disguised = True
        score += 30
        flags.append(
            {
                "code": "DOUBLE_EXTENSION",
                "severity": "critical",
                "title": "Fake Double File Extension Detected",
                "detail": f"'{clean_name}' hides an executable app extension behind a harmless document name.",
            }
        )

    # 2. Windows executable disguised as invite
    if magic_type == "WINDOWS_EXE":
        is_disguised = not lower_name.endswith(".exe")
        score += 65
        detected_type = "WINDOWS_EXE"
        flags.append(
            {
                "code": "WINDOWS_EXECUTABLE",
                "severity": "critical",
                "title": "Windows Program (.exe) Detected",
                "detail": "Wedding cards and festive invites are never Windows executable programs.",
            }
        )

    # 3. Inspect ZIP / APK structure safely in memory
    if magic_type == "ZIP_ARCHIVE":
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                infos = zf.infolist()[:MAX_ZIP_ENTRIES]
                names = {info.filename for info in infos}

                has_manifest = "AndroidManifest.xml" in names
                dex_infos = [
                    info for info in infos if re.fullmatch(r"classes\d*\.dex", info.filename)
                ]
                dex_count = len(dex_infos)

                if has_manifest or lower_name.endswith(".apk") or dex_count > 0:
                    is_apk = True
                    detected_type = "ANDROID_APK"

                    # Disguise check: APK pretending to be a PDF or image
                    if lower_name.endswith((".pdf", ".jpg", ".jpeg", ".png", ".docx")):
                        is_disguised = True
                        score += 35
                        flags.append(
                            {
                                "code": "MAGIC_BYTE_SPOOF",
                                "severity": "critical",
                                "title": "Android App Disguised as Document",
                                "detail": (
                                    f"The filename ends with '{lower_name.rsplit('.', 1)[-1]}', "
                                    "but its internal structure is an Android installer (.apk)!"
                                ),
                            }
                        )
                    elif not is_disguised:
                        # Any APK shared over WhatsApp carries baseline sideload risk
                        score += 15
                        flags.append(
                            {
                                "code": "SIDELOAD_APK",
                                "severity": "medium",
                                "title": "Direct Android Installer (.apk)",
                                "detail": "Installable .apk files shared via WhatsApp bypass Google Play Protect checks.",
                            }
                        )

                    # Festive / lure filename combined with APK = strong social engineering signal
                    if lure_category != "general_file":
                        score += 15
                        flags.append(
                            {
                                "code": "FESTIVE_LURE_APK",
                                "severity": "high",
                                "title": "Social-Engineering Lure Name",
                                "detail": f"Uses a '{lure_category.replace('_', ' ')}' theme commonly exploited in Indian WhatsApp APK scams.",
                            }
                        )

                    # Parse binary AndroidManifest.xml (capped at 2 MB)
                    if has_manifest:
                        with zf.open("AndroidManifest.xml", "r") as mf:
                            manifest_bytes = mf.read(MAX_MANIFEST_BYTES)
                        axml_info = parse_axml_manifest(manifest_bytes)
                        valid_axml = axml_info["valid_axml"]
                        package_name = axml_info["package_name"]
                        permissions = axml_info["permissions"]
                        intent_actions = axml_info.get("intent_actions", [])

                        if "android.provider.Telephony.SMS_RECEIVED" in intent_actions:
                            score += 18
                            flags.append(
                                {
                                    "code": "SMS_RECEIVED_HIJACK",
                                    "severity": "critical",
                                    "title": "Hidden Incoming SMS Broadcast Receiver",
                                    "detail": "Registers Telephony.SMS_RECEIVED to intercept bank/UPI OTPs in the background.",
                                }
                            )
                        if "android.app.action.DEVICE_ADMIN_ENABLED" in intent_actions:
                            score += 18
                            flags.append(
                                {
                                    "code": "DEVICE_ADMIN_LOCK",
                                    "severity": "critical",
                                    "title": "Anti-Uninstall Device Admin Receiver",
                                    "detail": "Requests Device Admin control, which scammers use to block victims from uninstalling the app.",
                                }
                            )

                    # Inspect APK Signing Certificate (META-INF/*.RSA / .DSA / .EC)
                    signer_info = inspect_apk_signer(zf)
                    if not signer_info["signed"]:
                        score += 15
                        flags.append(
                            {
                                "code": "UNSIGNED_APK",
                                "severity": "high",
                                "title": "Unsigned Android Package",
                                "detail": signer_info["summary"],
                            }
                        )
                    elif signer_info["is_debug_or_suspicious"]:
                        score += 15
                        flags.append(
                            {
                                "code": "DEBUG_SIGNED_APK",
                                "severity": "high",
                                "title": "Debug / Self-Signed Placeholder Certificate",
                                "detail": signer_info["summary"],
                            }
                        )

                    # Scan classes*.dex bytes (capped at 2 MB total) using binary DEX parser + URL extractor
                    remaining = MAX_DEX_SCAN_BYTES
                    dex_chunks: list[bytes] = []
                    for d_info in dex_infos:
                        if remaining <= 0:
                            break
                        with zf.open(d_info, "r") as df:
                            chunk = df.read(remaining)
                        dex_chunks.append(chunk)
                        remaining -= len(chunk)
                    if dex_chunks:
                        primary_dex = dex_chunks[0]
                        all_dex_bytes = b"\n".join(dex_chunks)
                        dex_analysis = analyze_dex_payload(primary_dex)
                        extracted_urls = extract_urls_and_ips_from_dex(all_dex_bytes)

                        if dex_analysis["telegram_bots"]:
                            score += 28
                            flags.append(
                                {
                                    "code": "TELEGRAM_BOT_EXFIL",
                                    "severity": "critical",
                                    "title": "Telegram Bot OTP Exfiltration Channel Detected",
                                    "detail": (
                                        "Hardcodes api.telegram.org/bot... — the #1 exfiltration method used by "
                                        "Indian wedding-invite APK scams to steal bank OTPs silently."
                                    ),
                                }
                            )
                        if dex_analysis["firebase_dbs"]:
                            score += 16
                            flags.append(
                                {
                                    "code": "FIREBASE_EXFIL_DB",
                                    "severity": "high",
                                    "title": "External Firebase Database Endpoint Found",
                                    "detail": f"Connects to external Firebase DB ({dex_analysis['firebase_dbs'][0]}).",
                                }
                            )
                        if dex_analysis["targeted_upi_apps"]:
                            score += 22
                            targets_str = ", ".join(dex_analysis["targeted_upi_apps"])
                            flags.append(
                                {
                                    "code": "INDIAN_UPI_APP_TARGETING",
                                    "severity": "critical",
                                    "title": f"Directly Targets Indian UPI Apps ({targets_str})",
                                    "detail": (
                                        f"Hardcodes package names for {targets_str} inside classes.dex — "
                                        "a wedding card has zero reason to inspect banking/UPI apps."
                                    ),
                                }
                            )
                        for api_hit in dex_analysis["api_hits"][:4]:
                            score += min(api_hit["weight"], 12)
                        if extracted_urls:
                            score += 15
                            flags.append(
                                {
                                    "code": "HARDCODED_SERVER_URL",
                                    "severity": "high",
                                    "title": "Hidden External Server Found in App Code",
                                    "detail": f"Found {len(extracted_urls)} hardcoded endpoint(s) inside classes.dex (e.g., {extracted_urls[0]}).",
                                }
                            )
                else:
                    # Could be DOCX/XLSX (also ZIP archives) or generic ZIP
                    if "[Content_Types].xml" in names:
                        detected_type = "OFFICE_DOC"
                    else:
                        detected_type = "ZIP_ARCHIVE"
                        score += 10
                        flags.append(
                            {
                                "code": "GENERIC_ZIP",
                                "severity": "low",
                                "title": "Compressed ZIP Archive",
                                "detail": "Contains compressed files. Verify the sender before extracting.",
                            }
                        )
        except zipfile.BadZipFile:
            score += 25
            flags.append(
                {
                    "code": "CORRUPT_ARCHIVE",
                    "severity": "medium",
                    "title": "Corrupted / Tampered Archive",
                    "detail": "File has ZIP/APK header bytes but could not be unpacked cleanly.",
                }
            )

    # 4. Score extracted Android permissions
    for perm in permissions:
        meta = PERMISSION_CATALOG.get(perm)
        if meta:
            score += meta["weight"]
            permission_details.append(
                {
                    "permission": perm,
                    "short_name": perm.replace("android.permission.", ""),
                    "severity": meta["severity"],
                    "label": meta["label"],
                    "plain": meta["plain"],
                }
            )
        else:
            permission_details.append(
                {
                    "permission": perm,
                    "short_name": perm.replace("android.permission.", ""),
                    "severity": "info",
                    "label": perm.replace("android.permission.", "").replace("_", " ").title(),
                    "plain": "Standard Android permission.",
                }
            )

    # Sort permission details with highest-severity threats first
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    permission_details.sort(key=lambda item: (severity_rank.get(item["severity"], 9), item["short_name"]))

    # Combo bonus: SMS OTP theft + Accessibility/Overlay = textbook Indian UPI stealer
    perm_set = set(permissions)
    has_sms = bool(perm_set & {"android.permission.RECEIVE_SMS", "android.permission.READ_SMS"})
    has_screen = bool(
        perm_set
        & {
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        }
    )
    if has_sms and has_screen:
        score += 15
        flags.append(
            {
                "code": "UPI_TROJAN_COMBO",
                "severity": "critical",
                "title": "Banking / UPI Spyware Combo Detected",
                "detail": "Combines SMS OTP interception with full screen-control / overlay access.",
            }
        )

    # 5. Genuine PDF verification (strict executable action-dictionary check, zero false positives on prose)
    if magic_type == "PDF":
        detected_type = "PDF"
        has_active_js = bool(PDF_ACTIVE_JS_RE.search(file_bytes))
        has_active_launch = bool(PDF_ACTIVE_LAUNCH_RE.search(file_bytes))
        if has_active_js or has_active_launch:
            score += 45
            flags.append(
                {
                    "code": "PDF_EMBEDDED_SCRIPT",
                    "severity": "high",
                    "title": "Active Executable Action Inside PDF",
                    "detail": (
                        "Contains an executable PDF /S /JavaScript or /S /Launch action dictionary, "
                        "which normal invitations and study documents never require."
                    ),
                }
            )
        else:
            flags.append(
                {
                    "code": "VERIFIED_PDF_HEADER",
                    "severity": "safe",
                    "title": "Genuine PDF Structure Verified",
                    "detail": "Starts with valid %PDF- magic bytes and contains no hidden Android app installer or executable PDF actions.",
                }
            )

    risk_score = max(0, min(100, score))
    verdict = _verdict_from_score(risk_score)
    attack_chains = (
        _build_attack_chains(permissions, is_disguised, extracted_urls, lure_category)
        if (is_apk or risk_score >= 25)
        else []
    )
    summary_en, safety_actions = _build_summary(
        verdict, clean_name, detected_type, is_disguised, permissions, attack_chains
    )

    return {
        "input_type": "file",
        "filename": clean_name,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "magic_type": magic_type,
        "detected_type": detected_type,
        "is_apk": is_apk,
        "is_disguised": is_disguised,
        "valid_axml": valid_axml,
        "package_name": package_name,
        "dex_count": dex_count,
        "lure_category": lure_category,
        "risk_score": risk_score,
        "verdict": verdict,
        "permissions": permissions,
        "permission_details": permission_details,
        "intent_actions": intent_actions,
        "dex_analysis": dex_analysis,
        "signer_info": signer_info,
        "extracted_urls": extracted_urls,
        "flags": flags,
        "attack_chains": attack_chains,
        "summary_en": summary_en,
        "safety_actions": safety_actions,
    }
