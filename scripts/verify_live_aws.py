"""
End-to-end live verification script against the deployed AWS Mumbai API Gateway.

Tests every single production route & AWS service:
  1. GET  /api/health
  2. File Scan: Sharma_Wedding_Invite_2026.pdf.apk  (S3 -> Lambda AXML/DEX -> Translate -> Polly -> DynamoDB)
  3. File Scan: Genuine_Wedding_Card.pdf            (Zero false positives -> SAFE 0/100)
  4. Screenshot Scan: Fake_WhatsApp_Wedding_Chat.png (S3 -> Lambda -> Amazon Rekognition OCR -> Translate -> Polly)
  5. URL Scan: /api/scan-url                        (Scam link + RDAP/URLhaus + Translate -> Polly)
  6. GET  /api/radar                                (DynamoDB RADAR#ACTIVE)
"""

from __future__ import annotations

import json
import pathlib
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEMOS = ROOT / "frontend" / "demos"
API_BASE = "https://k17aq96s40.execute-api.ap-south-1.amazonaws.com"


def http_json(method: str, url: str, payload: dict | None = None, timeout: int = 30) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def upload_and_poll(file_path: pathlib.Path) -> dict:
    raw = file_path.read_bytes()
    code, presign = http_json(
        "POST",
        f"{API_BASE}/api/presign",
        {"filename": file_path.name, "size_bytes": len(raw)},
    )
    assert code == 200, f"presign failed: {code}"

    put_req = urllib.request.Request(
        presign["upload_url"],
        data=raw,
        headers={"Content-Type": "application/octet-stream"},
        method="PUT",
    )
    with urllib.request.urlopen(put_req, timeout=30) as put_resp:
        assert put_resp.status in (200, 204), f"S3 PUT failed: {put_resp.status}"

    scan_id = presign["scan_id"]
    for _ in range(25):
        c, res = http_json("GET", f"{API_BASE}/api/result/{scan_id}")
        if c == 200 and res.get("status") == "COMPLETED":
            return res
        if c == 200 and res.get("status") == "FAILED":
            raise RuntimeError(f"Scan FAILED on AWS: {res}")
        time.sleep(1.5)
    raise TimeoutError(f"Timed out waiting for scan_id={scan_id}")


def verify_audio_url(url: str) -> int:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = resp.read()
        return len(body)


def main() -> None:
    print(f"Auditing live AWS API: {API_BASE}\n")

    # 1. Health
    code, health = http_json("GET", f"{API_BASE}/api/health")
    print(f"[1/6] /api/health -> HTTP {code}: {health}")
    assert code == 200 and health.get("status") == "ok"

    # 2. Fake Wedding Invite .pdf.apk
    apk_res = upload_and_poll(DEMOS / "Sharma_Wedding_Invite_2026.pdf.apk")
    hi_ok = bool(apk_res.get("translations", {}).get("hi"))
    bn_ok = bool(apk_res.get("translations", {}).get("bn"))
    hi_audio = apk_res.get("audio_urls", {}).get("hi", "")
    mp3_bytes = verify_audio_url(hi_audio) if hi_audio else 0
    print(
        f"[2/6] Fake Wedding APK -> verdict={apk_res['verdict']} score={apk_res['risk_score']} "
        f"parse_ms={apk_res.get('parse_ms')} axml={apk_res.get('valid_axml')} "
        f"dex={apk_res.get('dex_analysis', {}).get('valid_dex_header')} "
        f"upi_targets={apk_res.get('dex_analysis', {}).get('targeted_upi_apps')} "
        f"translate(hi/bn)={hi_ok}/{bn_ok} polly_hi_mp3={mp3_bytes}B"
    )
    assert apk_res["verdict"] == "DANGER" and apk_res["risk_score"] >= 90
    assert hi_ok and bn_ok and mp3_bytes > 1000

    # 3. Clean Genuine Wedding Card PDF
    pdf_res = upload_and_poll(DEMOS / "Genuine_Wedding_Card.pdf")
    print(
        f"[3/6] Clean PDF -> verdict={pdf_res['verdict']} score={pdf_res['risk_score']} "
        f"parse_ms={pdf_res.get('parse_ms')}"
    )
    assert pdf_res["verdict"] == "SAFE" and pdf_res["risk_score"] == 0

    # 4. WhatsApp Scam Screenshot via Amazon Rekognition OCR
    shot_res = upload_and_poll(DEMOS / "Fake_WhatsApp_Wedding_Chat.png")
    print(
        f"[4/6] WhatsApp Screenshot (Rekognition) -> verdict={shot_res['verdict']} "
        f"score={shot_res['risk_score']} lines={shot_res.get('ocr_line_count')} "
        f"apk_mentions={shot_res.get('apk_mentions')} parse_ms={shot_res.get('parse_ms')}"
    )
    assert shot_res["detected_type"] == "WHATSAPP_SCREENSHOT"
    assert shot_res["verdict"] == "DANGER" and shot_res["risk_score"] >= 80
    assert shot_res.get("ocr_line_count", 0) >= 5

    # 5. Instant URL Scan
    code, url_res = http_json(
        "POST",
        f"{API_BASE}/api/scan-url",
        {"text": "Open wedding card: http://xn--sharma-wedding.xyz/invite.pdf.apk"},
    )
    print(
        f"[5/6] URL Scan -> HTTP {code} verdict={url_res['verdict']} "
        f"score={url_res['risk_score']} parse_ms={url_res.get('parse_ms')}"
    )
    assert code == 200 and url_res["verdict"] == "DANGER"

    # 6. Live Radar
    code, radar = http_json("GET", f"{API_BASE}/api/radar")
    print(
        f"[6/6] Live Radar -> HTTP {code} total_alerts={radar.get('total_alerts')} "
        f"total_detections={radar.get('total_detections')}"
    )
    assert code == 200 and radar.get("total_alerts", 0) >= 1

    print("\nALL 6 LIVE AWS CHECKS PASSED!")


if __name__ == "__main__":
    main()
