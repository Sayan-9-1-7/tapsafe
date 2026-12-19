"""
Lambda 2: `s3_apk_dissector`

Triggered AUTOMATICALLY by S3 `ObjectCreated` whenever a suspicious file lands
in the locked S3 Quarantine bucket (`uploads/<scan_id>/<filename>`).

Pipeline (100% static, ZERO code execution):
  1. Download bytes into memory (capped at 15 MB).
  2. Run `analyze_file_bytes` (magic bytes + AXML binary parser + DEX URL scan).
  3. Translate warning to Hindi & Bengali via Amazon Translate.
  4. Synthesize Hindi & Indian English voice MP3s via Amazon Polly -> S3 Audio bucket.
  5. Save result + increment SHA-256 viral counter + update Live Radar in DynamoDB.
"""

from __future__ import annotations

import datetime
import os
import time
import urllib.parse
from typing import Any

from core.apk_analyzer import analyze_file_bytes, detect_magic_type
from core.aws_enricher import (
    _get_client,
    _get_table,
    persist_scan_and_update_radar,
    synthesize_voice_alerts,
    to_dynamodb_safe,
    translate_summary,
)
from core.screenshot_analyzer import analyze_screenshot_ocr

MAX_OBJECT_BYTES = 15 * 1024 * 1024  # 15 MB cap


def _extract_scan_id_and_filename(s3_key: str) -> tuple[str, str]:
    # Expected key: uploads/<scan_id>/<filename>
    parts = s3_key.split("/")
    if len(parts) >= 3 and parts[0] == "uploads":
        return parts[1], "/".join(parts[2:])
    # Fallback for direct console uploads
    fname = parts[-1] or "uploaded_file"
    return f"direct-{int(time.time())}", fname


def _mark_failed(table_name: str, scan_id: str, filename: str, reason: str) -> None:
    if not table_name:
        return
    try:
        table = _get_table(table_name)
        now_epoch = int(time.time())
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        table.put_item(
            Item=to_dynamodb_safe(
                {
                    "PK": f"SCAN#{scan_id}",
                    "SK": "META",
                    "scan_id": scan_id,
                    "status": "FAILED",
                    "filename": filename,
                    "error": reason[:400],
                    "created_at": now_iso,
                    "expires_at": now_epoch + 7 * 86400,
                }
            )
        )
    except Exception as exc:
        print(f"[ERROR] Failed to write FAILED status for {scan_id}: {exc}")


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    table_name = os.environ.get("TABLE_NAME", "")
    audio_bucket = os.environ.get("AUDIO_BUCKET", "")
    s3 = _get_client("s3")

    processed = 0
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        raw_key = record["s3"]["object"]["key"]
        s3_key = urllib.parse.unquote_plus(raw_key)
        scan_id, filename = _extract_scan_id_and_filename(s3_key)

        print(f"[DISSECTOR] Starting static analysis: scan_id={scan_id} file={filename} bucket={bucket}")
        try:
            head = s3.head_object(Bucket=bucket, Key=s3_key)
            size = int(head.get("ContentLength", 0))
            if size > MAX_OBJECT_BYTES:
                _mark_failed(table_name, scan_id, filename, "File exceeded 15 MB quarantine limit.")
                continue

            obj = s3.get_object(Bucket=bucket, Key=s3_key)
            file_bytes = obj["Body"].read(MAX_OBJECT_BYTES + 1)
            if len(file_bytes) > MAX_OBJECT_BYTES:
                _mark_failed(table_name, scan_id, filename, "File exceeded 15 MB quarantine limit.")
                continue

            t0 = time.perf_counter()
            magic = detect_magic_type(file_bytes)
            if magic in ("PNG", "JPEG"):
                # Use Amazon Rekognition DetectText directly on the quarantined S3 image
                ocr_lines: list[str] = []
                try:
                    rekognition = _get_client("rekognition")
                    rk_resp = rekognition.detect_text(
                        Image={"S3Object": {"Bucket": bucket, "Name": s3_key}}
                    )
                    for det in rk_resp.get("TextDetections", []):
                        if det.get("Type") == "LINE" and det.get("DetectedText"):
                            ocr_lines.append(det["DetectedText"])
                except Exception as rk_exc:
                    print(f"[WARN] Amazon Rekognition DetectText failed for {scan_id}: {rk_exc}")
                report = analyze_screenshot_ocr(
                    "\n".join(ocr_lines),
                    filename=filename,
                    raw_bytes=file_bytes,
                    live_url_lookup=True,
                )
            else:
                report = analyze_file_bytes(file_bytes, filename)
            report["parse_ms"] = max(1, int((time.perf_counter() - t0) * 1000))

            translations = translate_summary(report["summary_en"], report=report)
            audio_keys = synthesize_voice_alerts(scan_id, translations, audio_bucket)
            saved = persist_scan_and_update_radar(
                scan_id, report, translations, audio_keys, table_name
            )
            processed += 1
            print(
                f"[DISSECTOR] Completed scan_id={scan_id} type={saved['detected_type']} "
                f"verdict={saved['verdict']} score={saved['risk_score']} "
                f"parse_ms={saved.get('parse_ms')} hits={saved['campaign_hits']}"
            )
        except Exception as exc:
            print(f"[ERROR] Dissection failed for {scan_id}: {exc}")
            _mark_failed(table_name, scan_id, filename, str(exc))

    return {"processed": processed}
