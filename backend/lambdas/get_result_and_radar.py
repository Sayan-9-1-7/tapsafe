"""
Lambda 3: `get_result_and_radar`

Handles API Gateway HTTP API read routes:
  1. GET /api/result/{scan_id} -> Fetch scan status/report from DynamoDB +
                                  attach fresh pre-signed GET URLs for Polly audio.
  2. GET /api/radar            -> Query `PK = RADAR#ACTIVE` (newest first) for
                                  the Live Festive Scam Wave Radar.
  3. GET /api/health           -> Quick deployment health check.
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any

from core import APP_NAME
from core.aws_enricher import _get_table, json_response, presign_audio_urls

SCAN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


def _parse_json_body(event: dict[str, Any]) -> dict[str, Any] | None:
    raw = event.get("body") or "{}"
    if isinstance(raw, dict):
        return raw
    if event.get("isBase64Encoded") and isinstance(raw, str):
        try:
            raw = base64.b64decode(raw).decode("utf-8", errors="ignore")
        except Exception:
            return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def handle_get_result(scan_id: str) -> dict[str, Any]:
    table_name = os.environ.get("TABLE_NAME", "")
    audio_bucket = os.environ.get("AUDIO_BUCKET", "")
    if not scan_id or not SCAN_ID_RE.match(scan_id):
        return json_response(400, {"error": "Invalid or missing scan_id."})

    table = _get_table(table_name)
    resp = table.get_item(Key={"PK": f"SCAN#{scan_id}", "SK": "META"})
    item = resp.get("Item")
    if not item:
        return json_response(404, {"error": "Scan not found.", "scan_id": scan_id})

    audio_keys = item.get("audio_keys") or {}
    audio_urls = presign_audio_urls(audio_keys, audio_bucket) if item.get("status") == "COMPLETED" else {}

    payload = {k: v for k, v in item.items() if k not in ("PK", "SK", "audio_keys", "expires_at")}
    payload["audio_urls"] = audio_urls
    return json_response(200, payload)


def handle_get_radar() -> dict[str, Any]:
    from boto3.dynamodb.conditions import Key  # type: ignore

    table_name = os.environ.get("TABLE_NAME", "")
    table = _get_table(table_name)
    resp = table.query(
        KeyConditionExpression=Key("PK").eq("RADAR#ACTIVE"),
        ScanIndexForward=False,
        Limit=100,
    )
    items = resp.get("Items", [])
    cleaned = []
    for item in items:
        row = {k: v for k, v in item.items() if k not in ("PK", "SK", "expires_at")}
        row["radar_sk"] = item.get("SK", "")
        cleaned.append(row)
    cleaned.sort(key=lambda x: str(x.get("last_seen") or x.get("created_at") or ""), reverse=True)
    total_waves = len(cleaned)
    total_hits = sum(int(item.get("scan_count", 1)) for item in cleaned)
    return json_response(
        200,
        {
            "app_name": APP_NAME,
            "total_alerts": total_waves,
            "total_detections": total_hits,
            "items": cleaned[:20],
        },
    )


def handle_delete_radar(event: dict[str, Any]) -> dict[str, Any]:
    from boto3.dynamodb.conditions import Key  # type: ignore

    body = _parse_json_body(event)
    if body is None:
        return json_response(400, {"error": "Invalid JSON request body."})
    table_name = os.environ.get("TABLE_NAME", "")
    table = _get_table(table_name)

    if body.get("clear_all"):
        deleted = 0
        query_kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("PK").eq("RADAR#ACTIVE"),
            "ProjectionExpression": "PK, SK",
        }
        while True:
            resp = table.query(**query_kwargs)
            for item in resp.get("Items", []):
                table.delete_item(Key={"PK": item["PK"], "SK": item["SK"]})
                deleted += 1
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            query_kwargs["ExclusiveStartKey"] = last_key
        return json_response(200, {"deleted": deleted, "clear_all": True})

    radar_sk = str(body.get("radar_sk") or "").strip()
    if not radar_sk or not radar_sk.startswith("WAVE#"):
        return json_response(400, {"error": "Missing or invalid radar_sk (or set clear_all: true)."})

    table.delete_item(Key={"PK": "RADAR#ACTIVE", "SK": radar_sk})
    return json_response(200, {"deleted": 1, "radar_sk": radar_sk})


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    raw_path = event.get("rawPath") or event.get("path") or ""
    method = (
        event.get("requestContext", {}).get("http", {}).get("method")
        or event.get("httpMethod")
        or "GET"
    ).upper()

    if method == "OPTIONS":
        return json_response(200, {"ok": True})

    if raw_path.endswith("/health"):
        return json_response(
            200,
            {
                "status": "ok",
                "app_name": APP_NAME,
                "region": os.environ.get("AWS_REGION", "ap-south-1"),
            },
        )

    if raw_path.endswith("/radar/delete") and method == "POST":
        return handle_delete_radar(event)

    if raw_path.endswith("/radar"):
        return handle_get_radar()

    path_params = event.get("pathParameters") or {}
    scan_id = path_params.get("scan_id")
    if not scan_id and "/result/" in raw_path:
        scan_id = raw_path.rsplit("/result/", 1)[-1].strip("/")

    if scan_id:
        return handle_get_result(scan_id)

    return json_response(404, {"error": f"Unknown route: {raw_path}"})
