"""Unit tests for the pure-Python APK/AXML and URL forensic core."""

from __future__ import annotations

import io
import pathlib
import sys
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "demo_assets"))

from core.apk_analyzer import analyze_file_bytes  # noqa: E402
from core.axml_parser import parse_axml_manifest  # noqa: E402
from core.screenshot_analyzer import analyze_screenshot_ocr  # noqa: E402
from core.url_analyzer import analyze_url_or_message  # noqa: E402
from generate_demo_samples import (  # noqa: E402
    build_clean_pdf_bytes,
    build_harmless_apk_bytes,
    build_valid_axml,
)


class TestAxmlParser(unittest.TestCase):
    def test_parses_utf16_and_utf8_axml(self) -> None:
        perms = [
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ]
        for use_utf8 in (False, True):
            raw = build_valid_axml("com.test.wedding", perms, use_utf8=use_utf8)
            parsed = parse_axml_manifest(raw)
            self.assertTrue(parsed["valid_axml"])
            self.assertEqual(parsed["package_name"], "com.test.wedding")
            self.assertEqual(set(parsed["permissions"]), set(perms))

    def test_handles_truncated_bytes_safely(self) -> None:
        parsed = parse_axml_manifest(b"\x03\x00\x08\x00\xff\xff")
        self.assertFalse(parsed["valid_axml"])
        self.assertEqual(parsed["permissions"], [])


class TestApkAnalyzer(unittest.TestCase):
    def test_wedding_invite_pdf_apk_is_danger(self) -> None:
        apk_bytes = build_harmless_apk_bytes(
            package_name="com.wedding.invite.fake",
            permissions=[
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_CONTACTS",
            ],
            dummy_urls=["http://otp-steal.example/collect"],
        )
        report = analyze_file_bytes(apk_bytes, "Sharma_Wedding_Invite_2026.pdf.apk")
        self.assertEqual(report["verdict"], "DANGER")
        self.assertGreaterEqual(report["risk_score"], 90)
        self.assertTrue(report["is_apk"])
        self.assertTrue(report["is_disguised"])
        self.assertTrue(report["valid_axml"])
        self.assertEqual(report["lure_category"], "wedding_invite")
        self.assertEqual(len(report["attack_chains"]), 3)
        self.assertIn("http://otp-steal.example/collect", report["extracted_urls"])

    def test_apk_renamed_to_pdf_caught_by_magic_bytes(self) -> None:
        apk_bytes = build_harmless_apk_bytes(
            package_name="com.sneaky.spoof",
            permissions=["android.permission.READ_SMS"],
            dummy_urls=[],
        )
        report = analyze_file_bytes(apk_bytes, "Wedding_Card.pdf")
        self.assertEqual(report["verdict"], "DANGER")
        self.assertTrue(report["is_disguised"])
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("MAGIC_BYTE_SPOOF", codes)

    def test_genuine_pdf_is_safe(self) -> None:
        pdf_bytes = build_clean_pdf_bytes()
        report = analyze_file_bytes(pdf_bytes, "Genuine_Wedding_Card.pdf")
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["detected_type"], "PDF")
        self.assertFalse(report["is_apk"])
        self.assertEqual(report["attack_chains"], [])

    def test_computer_security_lecture_pdf_has_zero_false_positive(self) -> None:
        # Regression test: Security notes mentioning /JavaScript or /Launch as plain text must stay SAFE
        lecture_pdf = build_clean_pdf_bytes(
            "Computer Security Lecture: PDF /JavaScript and /Launch Attack Vectors"
        )
        report = analyze_file_bytes(lecture_pdf, "Computer_Security_Unit4.pdf")
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["risk_score"], 0)

    def test_real_active_js_action_pdf_is_flagged(self) -> None:
        malicious_pdf = (
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction "
            b"<< /S /JavaScript /JS (app.alert('pwn')) >> >>\nendobj\n%%EOF"
        )
        report = analyze_file_bytes(malicious_pdf, "Invoice_Script.pdf")
        self.assertEqual(report["verdict"], "SUSPICIOUS")
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("PDF_EMBEDDED_SCRIPT", codes)

    def test_normal_pdf_with_js_string_or_form_stays_safe(self) -> None:
        normal_pdf = b"%PDF-1.4\n1 0 obj\n<< /S /JavaScript /JS (pageNum) >>\nendobj\n%%EOF"
        report = analyze_file_bytes(normal_pdf, "Cryptographic_Protocols_UNIT_IV.pdf")
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["risk_score"], 0)

    def test_deep_dex_telegram_upi_and_cert_forensics(self) -> None:
        apk_bytes = build_harmless_apk_bytes(
            package_name="com.wedding.deep.test",
            permissions=["android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"],
            intent_actions=["android.provider.Telephony.SMS_RECEIVED", "android.app.action.DEVICE_ADMIN_ENABLED"],
            dummy_urls=["https://api.telegram.org/bot12345:DEMO/sendMessage"],
            dex_strings=["SmsManager", "performGlobalAction", "com.phonepe.app", "net.one97.paytm"],
            include_debug_cert=True,
        )
        report = analyze_file_bytes(apk_bytes, "Sharma_Wedding_Invite.pdf.apk")
        self.assertEqual(report["verdict"], "DANGER")
        self.assertTrue(report["dex_analysis"]["valid_dex_header"])
        self.assertIn("PhonePe", report["dex_analysis"]["targeted_upi_apps"])
        self.assertIn("Paytm", report["dex_analysis"]["targeted_upi_apps"])
        self.assertTrue(report["dex_analysis"]["telegram_bots"])
        self.assertTrue(report["signer_info"]["is_debug_or_suspicious"])
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("TELEGRAM_BOT_EXFIL", codes)
        self.assertIn("INDIAN_UPI_APP_TARGETING", codes)
        self.assertIn("SMS_RECEIVED_HIJACK", codes)
        self.assertIn("DEVICE_ADMIN_LOCK", codes)
        self.assertIn("DEBUG_SIGNED_APK", codes)

    def test_corrupt_zip_does_not_crash(self) -> None:
        bad_bytes = b"PK\x03\x04not_a_real_zip_body"
        report = analyze_file_bytes(bad_bytes, "broken.apk")
        self.assertIn(report["verdict"], ("SUSPICIOUS", "DANGER"))
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("CORRUPT_ARCHIVE", codes)

    def test_docx_is_not_falsely_flagged_as_apk(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
            zf.writestr("word/document.xml", "<w:document/>")
        report = analyze_file_bytes(buf.getvalue(), "Notes.docx")
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["detected_type"], "OFFICE_DOC")


class TestUrlAnalyzer(unittest.TestCase):
    def test_scam_whatsapp_wedding_apk_link(self) -> None:
        msg = "Namaste! Sharma family invites you. Open card: http://xn--sharma-card.xyz/wedding.pdf.apk"
        report = analyze_url_or_message(msg, live_lookup=False)
        self.assertEqual(report["verdict"], "DANGER")
        self.assertGreaterEqual(report["risk_score"], 85)
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("URL_DOUBLE_EXT_APK", codes)
        self.assertIn("HOMOGLYPH_DOMAIN", codes)
        self.assertIn("SUSPICIOUS_TLD", codes)

    def test_brand_impersonation_sbi_kyc(self) -> None:
        report = analyze_url_or_message(
            "URGENT: Your SBI KYC blocked! Update now: http://sbi-kyc-update.top/verify",
            live_lookup=False,
        )
        self.assertEqual(report["verdict"], "DANGER")
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("BRAND_IMPERSONATION", codes)

    def test_official_gov_url_is_safe(self) -> None:
        report = analyze_url_or_message("https://sancharsaathi.gov.in/", live_lookup=False)
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["risk_score"], 0)

    def test_benign_substring_does_not_trigger_brand_false_positive(self) -> None:
        report = analyze_url_or_message("https://example.com/charts/xaxis-guide", live_lookup=False)
        self.assertEqual(report["verdict"], "SAFE")
        codes = {f["code"] for f in report["flags"]}
        self.assertNotIn("BRAND_IMPERSONATION", codes)

    def test_glued_brand_impersonation_domain_still_caught(self) -> None:
        report = analyze_url_or_message("http://sbikyc-alert.xyz/login", live_lookup=False)
        self.assertEqual(report["verdict"], "DANGER")
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("BRAND_IMPERSONATION", codes)


class TestScreenshotAnalyzer(unittest.TestCase):
    def test_whatsapp_scam_screenshot_with_pdf_apk_is_danger(self) -> None:
        ocr = (
            "Sharma Family Group\n"
            "Namaste! Please download wedding card:\n"
            "Sharma_Wedding_Invite_2026.pdf.apk\n"
            "4.8 MB • APK • Tap to install\n"
            "Allow Unknown Sources if Android asks.\n"
        )
        report = analyze_screenshot_ocr(ocr, "Fake_WhatsApp_Wedding_Chat.png", live_url_lookup=False)
        self.assertEqual(report["verdict"], "DANGER")
        self.assertGreaterEqual(report["risk_score"], 70)
        self.assertEqual(report["detected_type"], "WHATSAPP_SCREENSHOT")
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("SCREENSHOT_DOUBLE_EXT_APK", codes)

    def test_digital_arrest_anydesk_screenshot_caught(self) -> None:
        ocr = "Mumbai Police CBI Officer: You are under Digital Arrest. Install AnyDesk immediately and share OTP."
        report = analyze_screenshot_ocr(ocr, "scam_chat.png", live_url_lookup=False)
        self.assertEqual(report["verdict"], "DANGER")
        codes = {f["code"] for f in report["flags"]}
        self.assertIn("DIGITAL_ARREST_SCAM", codes)
        self.assertIn("REMOTE_ACCESS_TRAP", codes)

    def test_clean_family_chat_screenshot_is_safe(self) -> None:
        ocr = "Happy Diwali everyone! Dinner is at 8 PM at home today."
        report = analyze_screenshot_ocr(ocr, "family_chat.png", live_url_lookup=False)
        self.assertEqual(report["verdict"], "SAFE")
        self.assertEqual(report["risk_score"], 0)


class TestFrontendIntegrity(unittest.TestCase):
    def test_all_js_dom_ids_exist_in_html(self) -> None:
        import re

        html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
        js = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
        missing = js_ids - html_ids
        self.assertEqual(missing, set(), f"Missing HTML IDs referenced by app.js: {missing}")


if __name__ == "__main__":
    unittest.main()
