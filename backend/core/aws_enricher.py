"""
Shared AWS integration helpers for Amazon Translate, Amazon Polly, S3 Audio,
and DynamoDB Single-Table persistence (`TapSafeTable`).

All boto3 clients are lazily initialized so the core modules stay 100% testable
offline without AWS credentials.
"""

from __future__ import annotations

import datetime
import json
import os
import time
from decimal import Decimal
from typing import Any

# Lazy-initialized boto3 resources (only imported when running against AWS)
_clients: dict[str, Any] = {}


def _get_client(service: str) -> Any:
    if service not in _clients:
        import boto3  # type: ignore

        if service == "s3":
            from botocore.config import Config  # type: ignore

            region = os.environ.get("AWS_REGION", "ap-south-1")
            _clients[service] = boto3.client(
                "s3",
                region_name=region,
                endpoint_url=f"https://s3.{region}.amazonaws.com",
                config=Config(signature_version="s3v4"),
            )
        else:
            _clients[service] = boto3.client(service)
    return _clients[service]


def _get_table(table_name: str) -> Any:
    key = f"ddb_table:{table_name}"
    if key not in _clients:
        import boto3  # type: ignore

        _clients[key] = boto3.resource("dynamodb").Table(table_name)
    return _clients[key]


def to_dynamodb_safe(obj: Any) -> Any:
    """Recursively convert Python floats to Decimal for DynamoDB compatibility."""
    if isinstance(obj, float):
        return Decimal(str(obj))
    if isinstance(obj, dict):
        return {k: to_dynamodb_safe(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [to_dynamodb_safe(v) for v in obj]
    return obj


def json_default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def json_response(status_code: int, body: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        },
        "body": json.dumps(body, default=json_default),
    }


def translate_summary(summary_en: str, translate_client: Any | None = None) -> dict[str, str]:
    """
    Translate the plain-English warning into Hindi (hi) and Bengali (bn)
    using Amazon Translate. Fails gracefully to English if unavailable.
    """
    translations = {"en": summary_en, "hi": "", "bn": ""}
    if not summary_en:
        return translations

    client = translate_client or _get_client("translate")
    for lang in ("hi", "bn"):
        try:
            resp = client.translate_text(
                Text=summary_en[:4500],
                SourceLanguageCode="en",
                TargetLanguageCode=lang,
            )
            translations[lang] = resp.get("TranslatedText", "")
        except Exception as exc:
            print(f"[WARN] Amazon Translate ({lang}) failed: {exc}")
            translations[lang] = ""
    return translations


def synthesize_voice_alerts(
    scan_id: str,
    translations: dict[str, str],
    audio_bucket: str,
    polly_client: Any | None = None,
    s3_client: Any | None = None,
) -> dict[str, str]:
    """
    Generate spoken MP3 alerts via Amazon Polly for Hindi (hi-IN) and Indian English (en-IN),
    storing them in the private S3 Audio bucket (24h lifecycle auto-delete).
    Returns a map of {lang: s3_key}.
    Note: Amazon Polly does not support Bengali (bn-IN); frontend uses browser speechSynthesis.
    """
    audio_keys: dict[str, str] = {}
    if not audio_bucket:
        return audio_keys

    p_client = polly_client or _get_client("polly")
    s_client = s3_client or _get_client("s3")

    voice_plan = [
        ("hi", translations.get("hi") or "", "hi-IN", [("neural", "Kajal"), ("standard", "Aditi")]),
        ("en", translations.get("en") or "", "en-IN", [("neural", "Kajal"), ("standard", "Aditi")]),
    ]

    for lang, text, lang_code, attempts in voice_plan:
        if not text:
            continue
        audio_bytes = None
        for engine, voice_id in attempts:
            try:
                resp = p_client.synthesize_speech(
                    Text=text[:2800],
                    OutputFormat="mp3",
                    VoiceId=voice_id,
                    Engine=engine,
                    LanguageCode=lang_code,
                )
                stream = resp.get("AudioStream")
                if stream is not None:
                    audio_bytes = stream.read()
                    break
            except Exception as exc:
                print(f"[WARN] Polly ({lang}/{engine}/{voice_id}) failed: {exc}")

        if audio_bytes:
            s3_key = f"audio/{scan_id}/{lang}.mp3"
            try:
                s_client.put_object(
                    Bucket=audio_bucket,
                    Key=s3_key,
                    Body=audio_bytes,
                    ContentType="audio/mpeg",
                )
                audio_keys[lang] = s3_key
            except Exception as exc:
                print(f"[WARN] S3 PutObject audio ({s3_key}) failed: {exc}")

    return audio_keys


def presign_audio_urls(
    audio_keys: dict[str, str],
    audio_bucket: str,
    s3_client: Any | None = None,
    expires_in: int = 3600,
) -> dict[str, str]:
    """Generate short-lived pre-signed GET URLs for private Polly MP3 files."""
    if not audio_keys or not audio_bucket:
        return {}
    s_client = s3_client or _get_client("s3")
    urls: dict[str, str] = {}
    for lang, key in audio_keys.items():
        if not key:
            continue
        try:
            urls[lang] = s_client.generate_presigned_url(
                "get_object",
                Params={"Bucket": audio_bucket, "Key": key},
                ExpiresIn=expires_in,
            )
        except Exception as exc:
            print(f"[WARN] Pre-sign audio GET failed for {key}: {exc}")
    return urls


def persist_scan_and_update_radar(
    scan_id: str,
    report: dict[str, Any],
    translations: dict[str, str],
    audio_keys: dict[str, str],
    table_name: str,
    table: Any | None = None,
) -> dict[str, Any]:
    """
    Save scan result to DynamoDB Single-Table (`TapSafeTable`), atomically
    increment the SHA-256 viral campaign counter (`ADD scan_count 1`), and
    update `RADAR#ACTIVE` if the item is SUSPICIOUS or DANGER.
    """
    ddb_table = table or _get_table(table_name)
    now_epoch = int(time.time())
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sha256 = report["sha256"]

    # 1. Atomic viral wave counter on PK = HASH#<sha256>, SK = SUMMARY
    campaign_hits = 1
    try:
        top_perms = [p.replace("android.permission.", "") for p in report.get("permissions", [])[:5]]
        resp = ddb_table.update_item(
            Key={"PK": f"HASH#{sha256}", "SK": "SUMMARY"},
            UpdateExpression=(
                "ADD scan_count :inc "
                "SET last_seen = :now, "
                "first_seen = if_not_exists(first_seen, :now), "
                "lure_category = :lure, "
                "risk_score = :score, "
                "verdict = :verdict, "
                "sample_name = :fname, "
                "top_permissions = :perms"
            ),
            ExpressionAttributeValues=to_dynamodb_safe(
                {
                    ":inc": 1,
                    ":now": now_iso,
                    ":lure": report.get("lure_category", "general_file"),
                    ":score": report.get("risk_score", 0),
                    ":verdict": report.get("verdict", "SAFE"),
                    ":fname": report.get("filename", "")[:120],
                    ":perms": top_perms,
                }
            ),
            ReturnValues="UPDATED_NEW",
        )
        raw_hits = resp.get("Attributes", {}).get("scan_count", 1)
        campaign_hits = int(raw_hits)
    except Exception as exc:
        print(f"[WARN] DynamoDB HASH# atomic update failed: {exc}")

    # 2. Save full SCAN#<scan_id> record (7-day TTL)
    enriched_record = {
        "PK": f"SCAN#{scan_id}",
        "SK": "META",
        "scan_id": scan_id,
        "status": "COMPLETED",
        **report,
        "translations": translations,
        "audio_keys": audio_keys,
        "campaign_hits": campaign_hits,
        "created_at": now_iso,
        "expires_at": now_epoch + 7 * 86400,
    }
    ddb_table.put_item(Item=to_dynamodb_safe(enriched_record))

    # 3. Publish to Live Festive Scam Wave Radar if risk >= 25 (14-day TTL)
    if report.get("risk_score", 0) >= 25:
        try:
            top_flags = [f.get("title", "") for f in report.get("flags", [])[:3]]
            radar_item = {
                "PK": "RADAR#ACTIVE",
                "SK": f"{now_iso}#{sha256[:12]}",
                "scan_id": scan_id,
                "sha256_prefix": sha256[:12],
                "input_type": report.get("input_type", "file"),
                "filename": report.get("filename", "")[:80],
                "lure_category": report.get("lure_category", "general_file"),
                "risk_score": report.get("risk_score", 0),
                "verdict": report.get("verdict", "SUSPICIOUS"),
                "top_flags": top_flags,
                "scan_count": campaign_hits,
                "created_at": now_iso,
                "expires_at": now_epoch + 14 * 86400,
            }
            ddb_table.put_item(Item=to_dynamodb_safe(radar_item))
        except Exception as exc:
            print(f"[WARN] DynamoDB RADAR#ACTIVE insert failed: {exc}")

    return enriched_record
