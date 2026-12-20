"""
Lambda 1: `presign_and_url_scan`

Handles two API Gateway HTTP API routes:
  1. POST /api/presign  -> Issues a 5-minute pre-signed S3 PUT URL (max 15 MB)
                           into the locked S3 Quarantine bucket and creates a
                           PENDING scan ticket in DynamoDB.
  2. POST /api/scan-url -> Runs instant WhatsApp URL/message analysis + RDAP +
                           URLhaus + Amazon Translate + Amazon Polly + DynamoDB.
"""

from __future__ import annotations

import base64
import datetime
import json
import os
import re
import time
import uuid
from typing import Any

from core.aws_enricher import (
    _get_client,
    _get_table,
    json_response,
    persist_scan_and_update_radar,
    presign_audio_urls,
    synthesize_voice_alerts,
    to_dynamodb_safe,
    translate_summary,
)
from core.url_analyzer import analyze_url_or_message

MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB hard cap
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _sanitize_filename(filename: str) -> str:
    base = (filename or "uploaded_file").replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip(".")
    return cleaned[:120] or "uploaded_file"


def _parse_body(event: dict[str, Any]) -> dict[str, Any]:
    raw = event.get("body") or "{}"
    if isinstance(raw, dict):
        return raw
    if event.get("isBase64Encoded") and isinstance(raw, str):
        try:
            raw = base64.b64decode(raw).decode("utf-8", errors="ignore")
        except Exception:
            return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def handle_presign(body: dict[str, Any]) -> dict[str, Any]:
    filename = _sanitize_filename(str(body.get("filename") or "uploaded_file"))
    try:
        size_bytes = int(body.get("size_bytes") or 0)
    except (TypeError, ValueError):
        return json_response(400, {"error": "Invalid size_bytes value."})
    if size_bytes < 0:
        return json_response(400, {"error": "Invalid negative file size."})
    if size_bytes > MAX_UPLOAD_BYTES:
        return json_response(
            400,
            {"error": f"File too large ({size_bytes} bytes). Maximum allowed size is 15 MB."},
        )

    quarantine_bucket = os.environ.get("QUARANTINE_BUCKET", "")
    table_name = os.environ.get("TABLE_NAME", "")
    if not quarantine_bucket or not table_name:
        return json_response(500, {"error": "Server missing S3/DynamoDB configuration."})

    scan_id = uuid.uuid4().hex[:16]
    s3_key = f"uploads/{scan_id}/{filename}"
    now_epoch = int(time.time())
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Create PENDING scan record in DynamoDB so polling works immediately
    ddb_table = _get_table(table_name)
    ddb_table.put_item(
        Item=to_dynamodb_safe(
            {
                "PK": f"SCAN#{scan_id}",
                "SK": "META",
                "scan_id": scan_id,
                "status": "PENDING",
                "input_type": "file",
                "filename": filename,
                "s3_key": s3_key,
                "created_at": now_iso,
                "expires_at": now_epoch + 7 * 86400,
            }
        )
    )

    s3 = _get_client("s3")
    upload_url = s3.generate_presigned_url(
        "put_object",
        Params={
            "Bucket": quarantine_bucket,
            "Key": s3_key,
            "ContentType": "application/octet-stream",
        },
        ExpiresIn=300,  # 5 minutes
    )

    return json_response(
        200,
        {
            "scan_id": scan_id,
            "filename": filename,
            "s3_key": s3_key,
            "upload_url": upload_url,
            "expires_in": 300,
            "max_bytes": MAX_UPLOAD_BYTES,
        },
    )


def handle_url_scan(body: dict[str, Any]) -> dict[str, Any]:
    text = str(body.get("text") or body.get("url") or "").strip()
    if not text:
        return json_response(400, {"error": "Please paste a link or WhatsApp message to scan."})
    if len(text) > 4000:
        text = text[:4000]

    table_name = os.environ.get("TABLE_NAME", "")
    audio_bucket = os.environ.get("AUDIO_BUCKET", "")
    scan_id = uuid.uuid4().hex[:16]

    t0 = time.perf_counter()
    report = analyze_url_or_message(text, live_lookup=True)
    report["parse_ms"] = max(1, int((time.perf_counter() - t0) * 1000))
    translations = translate_summary(report["summary_en"], report=report)
    audio_keys = synthesize_voice_alerts(scan_id, translations, audio_bucket)
    saved = persist_scan_and_update_radar(scan_id, report, translations, audio_keys, table_name)
    audio_urls = presign_audio_urls(audio_keys, audio_bucket)

    response_payload = {
        k: v for k, v in saved.items() if k not in ("PK", "SK", "audio_keys", "expires_at")
    }
    response_payload["audio_urls"] = audio_urls
    return json_response(200, response_payload)


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    raw_path = event.get("rawPath") or event.get("path") or ""
    method = (
        event.get("requestContext", {}).get("http", {}).get("method")
        or event.get("httpMethod")
        or "POST"
    ).upper()

    if method == "OPTIONS":
        return json_response(200, {"ok": True})

    body = _parse_body(event)
    if raw_path.endswith("/presign"):
        return handle_presign(body)
    if raw_path.endswith("/scan-url"):
        return handle_url_scan(body)

    return json_response(404, {"error": f"Unknown route: {raw_path}"})
