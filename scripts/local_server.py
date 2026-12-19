"""
Local full-stack preview server for TapSafe (zero AWS credentials required).

Mirrors the exact API routes of AWS API Gateway + S3 Quarantine + 3 Lambdas + DynamoDB:
  - Serves `frontend/` on http://127.0.0.1:8000
  - POST /api/presign
  - PUT  /api/local-upload/<scan_id>/<filename>  (triggers instant static analysis)
  - POST /api/scan-url
  - GET  /api/result/<scan_id>
  - GET  /api/radar
  - GET  /api/health

Run:
    python scripts/local_server.py
"""

from __future__ import annotations

import datetime
import json
import mimetypes
import pathlib
import sys
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
sys.path.insert(0, str(ROOT / "backend"))

from core import APP_NAME  # noqa: E402
from core.apk_analyzer import analyze_file_bytes  # noqa: E402
from core.url_analyzer import analyze_url_or_message  # noqa: E402

# In-memory mirrors of DynamoDB Single-Table partitions
SCANS: dict[str, dict[str, Any]] = {}
HASH_COUNTS: dict[str, int] = {}
RADAR: list[dict[str, Any]] = []


def _offline_translations(report: dict[str, Any]) -> dict[str, str]:
    """
    Friendly offline Hindi/Bengali translations for local preview before AWS Translate
    is deployed. On AWS Lambda, Amazon Translate dynamically translates every report.
    """
    verdict = report["verdict"]
    fname = report["filename"]
    if verdict == "DANGER":
        return {
            "en": report["summary_en"],
            "hi": (
                f"सावधान! '{fname}' को बिल्कुल इंस्टॉल या ओपन न करें। "
                "यह एक खतरनाक ठगी (स्कैम) फाइल है जो आपके बैंक OTP और फोन स्क्रीन को चुरा सकती है। "
                "इसे तुरंत WhatsApp से डिलीट करें और परिवार को सतर्क करें।"
            ),
            "bn": (
                f"সাবধান! '{fname}' একদমই ইনস্টল বা ওপেন করবেন না। "
                "এটি একটি বিপজ্জনক প্রতারণার ফাইল যা আপনার ব্যাঙ্কের OTP ও ফোন স্ক্রিন চুরি করতে পারে। "
                "এখনি WhatsApp থেকে ডিলিট করুন এবং পরিবারকে জানান।"
            ),
        }
    if verdict == "SUSPICIOUS":
        return {
            "en": report["summary_en"],
            "hi": (
                f"ध्यान दें! '{fname}' संदिग्ध लग रहा है। "
                "भेजने वाले को सीधे फोन करके पुष्टि किए बिना इसे न खोलें।"
            ),
            "bn": (
                f"সতর্ক থাকুন! '{fname}' সন্দেহজনক মনে হচ্ছে। "
                "যিনি পাঠিয়েছেন তাঁকে সরাসরি ফোন করে নিশ্চিত না হয়ে এটি খুলবেন না।"
            ),
        }
    return {
        "en": report["summary_en"],
        "hi": (
            f"अच्छी खबर! '{fname}' एक सुरक्षित दस्तावेज़ लग रहा है और इसमें कोई छुपा हुआ "
            "स्पाईवेयर ऐप या खतरनाक परमिशन नहीं मिली।"
        ),
        "bn": (
            f"ভালো খবর! '{fname}' একটি নিরাপদ নথি বলে মনে হচ্ছে এবং এর মধ্যে কোনো লুকানো "
            "স্পাইওয়্যার অ্যাপ বা বিপজ্জনক পারমিশন পাওয়া যায়নি।"
        ),
    }


def _save_report(scan_id: str, report: dict[str, Any]) -> dict[str, Any]:
    sha = report["sha256"]
    HASH_COUNTS[sha] = HASH_COUNTS.get(sha, 0) + 1
    hits = HASH_COUNTS[sha]
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    record = {
        "scan_id": scan_id,
        "status": "COMPLETED",
        **report,
        "translations": _offline_translations(report),
        "audio_urls": {},  # Local preview uses browser SpeechSynthesis; AWS uses Amazon Polly MP3
        "campaign_hits": hits,
        "created_at": now_iso,
    }
    SCANS[scan_id] = record

    if report.get("risk_score", 0) >= 60:
        sk = f"WAVE#{sha[:16]}"
        RADAR[:] = [x for x in RADAR if x.get("radar_sk") != sk]
        RADAR.insert(
            0,
            {
                "radar_sk": sk,
                "scan_id": scan_id,
                "sha256_prefix": sha[:12],
                "input_type": report.get("input_type", "file"),
                "filename": report.get("filename", "")[:80],
                "lure_category": report.get("lure_category", "general_file"),
                "risk_score": report.get("risk_score", 0),
                "verdict": report.get("verdict", "DANGER"),
                "top_flags": [f.get("title", "") for f in report.get("flags", [])[:3]],
                "scan_count": hits,
                "created_at": now_iso,
                "last_seen": now_iso,
            },
        )
        del RADAR[20:]
    return record


class TapSafeLocalHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"ok": True})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(200, {"status": "ok", "mode": "local_preview", "app_name": APP_NAME})
            return

        if path == "/api/radar":
            self._send_json(
                200,
                {
                    "app_name": APP_NAME,
                    "total_alerts": len(RADAR),
                    "total_detections": sum(int(x.get("scan_count", 1)) for x in RADAR),
                    "items": RADAR,
                },
            )
            return

        if path.startswith("/api/result/"):
            scan_id = path.rsplit("/", 1)[-1]
            rec = SCANS.get(scan_id)
            if not rec:
                self._send_json(404, {"error": "Scan not found."})
            else:
                self._send_json(200, rec)
            return

        # Static frontend files
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (FRONTEND_DIR / rel).resolve()
        if not str(target).startswith(str(FRONTEND_DIR.resolve())) or not target.is_file():
            self.send_error(404, "Not found")
            return

        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix in (".apk", ".pdf"):
            ctype = "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if parsed.path == "/api/presign":
            filename = str(body.get("filename") or "uploaded_file").strip()
            scan_id = uuid.uuid4().hex[:16]
            SCANS[scan_id] = {"scan_id": scan_id, "status": "PENDING", "filename": filename}
            upload_url = f"/api/local-upload/{scan_id}/{urllib.parse.quote(filename)}"
            self._send_json(
                200,
                {
                    "scan_id": scan_id,
                    "filename": filename,
                    "s3_key": f"uploads/{scan_id}/{filename}",
                    "upload_url": upload_url,
                    "expires_in": 300,
                },
            )
            return

        if parsed.path == "/api/radar/delete":
            if body.get("clear_all"):
                count = len(RADAR)
                RADAR.clear()
                self._send_json(200, {"deleted": count, "clear_all": True})
                return
            sk = str(body.get("radar_sk") or "")
            before = len(RADAR)
            RADAR[:] = [x for x in RADAR if x.get("radar_sk") != sk]
            self._send_json(200, {"deleted": before - len(RADAR), "radar_sk": sk})
            return

        if parsed.path == "/api/scan-url":
            text = str(body.get("text") or "").strip()
            if not text:
                self._send_json(400, {"error": "Please paste a link or WhatsApp message."})
                return
            scan_id = uuid.uuid4().hex[:16]
            # Fast offline+optional live URL scan
            report = analyze_url_or_message(text, live_lookup=True)
            record = _save_report(scan_id, report)
            self._send_json(200, record)
            return

        self._send_json(404, {"error": f"Unknown POST route: {parsed.path}"})

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/api/local-upload/"):
            parts = parsed.path[len("/api/local-upload/") :].split("/", 1)
            scan_id = parts[0]
            filename = urllib.parse.unquote(parts[1]) if len(parts) > 1 else "uploaded_file"
            length = int(self.headers.get("Content-Length", "0"))
            file_bytes = self.rfile.read(length)
            report = analyze_file_bytes(file_bytes, filename)
            _save_report(scan_id, report)
            self._send_json(200, {"ok": True, "scan_id": scan_id})
            return
        self._send_json(404, {"error": "Unknown PUT route"})

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[LOCAL-SERVER] {self.address_string()} - {fmt % args}")


def main() -> None:
    host = "127.0.0.1"
    port = 8000
    server = ThreadingHTTPServer((host, port), TapSafeLocalHandler)
    print(f"\n  TapSafe Local Preview Server running at: http://{host}:{port}\n")
    print("  Open that URL in Chrome/Firefox to test the full app right now!")
    print("  Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped local preview server.")


if __name__ == "__main__":
    main()
