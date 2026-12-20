"""Mocked end-to-end tests for all 3 AWS Lambda handlers (no AWS credentials needed)."""

from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "demo_assets"))

from core import aws_enricher  # noqa: E402
from generate_demo_samples import build_harmless_apk_bytes  # noqa: E402
from lambdas import get_result_and_radar, presign_and_url_scan, s3_apk_dissector  # noqa: E402


class FakeDynamoTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict] = {}

    def put_item(self, Item: dict) -> dict:
        self.items[(Item["PK"], Item["SK"])] = dict(Item)
        return {}

    def get_item(self, Key: dict) -> dict:
        item = self.items.get((Key["PK"], Key["SK"]))
        return {"Item": dict(item)} if item else {}

    def update_item(self, Key: dict, ExpressionAttributeValues: dict, **kwargs) -> dict:
        k = (Key["PK"], Key["SK"])
        existing = self.items.get(k, {"PK": Key["PK"], "SK": Key["SK"], "scan_count": 0})
        existing["scan_count"] = int(existing.get("scan_count", 0)) + int(
            ExpressionAttributeValues[":inc"]
        )
        self.items[k] = existing
        return {"Attributes": {"scan_count": existing["scan_count"]}}

    def delete_item(self, Key: dict) -> dict:
        self.items.pop((Key["PK"], Key["SK"]), None)
        return {}

    def query(self, **kwargs) -> dict:
        radar = [v for (pk, _sk), v in self.items.items() if pk == "RADAR#ACTIVE"]
        radar.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return {"Items": radar}


class FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, **kwargs) -> dict:
        self.objects[(Bucket, Key)] = Body
        return {}

    def head_object(self, Bucket: str, Key: str) -> dict:
        return {"ContentLength": len(self.objects[(Bucket, Key)])}

    def get_object(self, Bucket: str, Key: str) -> dict:
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def generate_presigned_url(self, ClientMethod: str, Params: dict, ExpiresIn: int = 300) -> str:
        return f"https://mock-s3.local/{Params['Bucket']}/{Params['Key']}?op={ClientMethod}"


class FakeTranslateClient:
    def translate_text(self, Text: str, SourceLanguageCode: str, TargetLanguageCode: str) -> dict:
        return {"TranslatedText": f"[{TargetLanguageCode}] {Text}"}


class FakePollyClient:
    def synthesize_speech(self, **kwargs) -> dict:
        return {"AudioStream": io.BytesIO(b"FAKE_MP3_BYTES")}


class FakeRekognitionClient:
    def detect_text(self, **kwargs) -> dict:
        return {
            "TextDetections": [
                {"Type": "LINE", "DetectedText": "Sharma Family Group"},
                {"Type": "LINE", "DetectedText": "Sharma_Wedding_Invite_2026.pdf.apk"},
                {"Type": "LINE", "DetectedText": "Allow Unknown Sources to install"},
            ]
        }


class TestLambdaPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.table = FakeDynamoTable()
        self.s3 = FakeS3Client()
        self.translate = FakeTranslateClient()
        self.polly = FakePollyClient()
        self.rekognition = FakeRekognitionClient()
        os.environ["QUARANTINE_BUCKET"] = "tapsafe-quarantine-test"
        os.environ["AUDIO_BUCKET"] = "tapsafe-audio-test"
        os.environ["TABLE_NAME"] = "TapSafeTable"

        aws_enricher._clients.clear()
        aws_enricher._clients["s3"] = self.s3
        aws_enricher._clients["translate"] = self.translate
        aws_enricher._clients["polly"] = self.polly
        aws_enricher._clients["rekognition"] = self.rekognition
        aws_enricher._clients["ddb_table:TapSafeTable"] = self.table

    def test_full_file_upload_dissect_and_poll_flow(self) -> None:
        # Step 1: Lambda 1 issues pre-signed URL + PENDING record
        presign_resp = presign_and_url_scan.handler(
            {
                "rawPath": "/api/presign",
                "requestContext": {"http": {"method": "POST"}},
                "body": json.dumps(
                    {"filename": "Sharma_Wedding_Invite_2026.pdf.apk", "size_bytes": 1024}
                ),
            },
            None,
        )
        self.assertEqual(presign_resp["statusCode"], 200)
        presign_data = json.loads(presign_resp["body"])
        scan_id = presign_data["scan_id"]
        s3_key = presign_data["s3_key"]

        # Simulate browser uploading harmless APK into S3 Quarantine
        apk_bytes = build_harmless_apk_bytes(
            "com.wedding.scam.test",
            [
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_CONTACTS",
            ],
            ["http://otp-steal.example/api"],
        )
        self.s3.put_object(Bucket="tapsafe-quarantine-test", Key=s3_key, Body=apk_bytes)

        # Step 2: Lambda 2 triggered by S3 ObjectCreated
        dissect_out = s3_apk_dissector.handler(
            {
                "Records": [
                    {
                        "s3": {
                            "bucket": {"name": "tapsafe-quarantine-test"},
                            "object": {"key": s3_key},
                        }
                    }
                ]
            },
            None,
        )
        self.assertEqual(dissect_out["processed"], 1)

        # Step 3: Lambda 3 serves completed result + pre-signed audio URLs
        result_resp = get_result_and_radar.handler(
            {
                "rawPath": f"/api/result/{scan_id}",
                "pathParameters": {"scan_id": scan_id},
                "requestContext": {"http": {"method": "GET"}},
            },
            None,
        )
        self.assertEqual(result_resp["statusCode"], 200)
        result = json.loads(result_resp["body"])
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["verdict"], "DANGER")
        self.assertEqual(result["campaign_hits"], 1)
        self.assertTrue(result["translations"]["hi"].startswith("[hi]"))
        self.assertTrue(result["translations"]["bn"].startswith("[bn]"))
        self.assertIn("hi", result["audio_urls"])
        self.assertIn("en", result["audio_urls"])

    def test_url_scan_and_radar_flow(self) -> None:
        with mock.patch("core.url_analyzer._lookup_rdap_age_days", return_value={"checked": False}), \
             mock.patch("core.url_analyzer._lookup_urlhaus", return_value={"checked": False, "listed": False}):
            resp = presign_and_url_scan.handler(
                {
                    "rawPath": "/api/scan-url",
                    "requestContext": {"http": {"method": "POST"}},
                    "body": json.dumps(
                        {"text": "Open wedding card: http://sharma-invite.xyz/card.pdf.apk"}
                    ),
                },
                None,
            )
        self.assertEqual(resp["statusCode"], 200)
        data = json.loads(resp["body"])
        self.assertEqual(data["verdict"], "DANGER")
        self.assertIn("hi", data["audio_urls"])

        # Verify radar endpoint works cleanly (mock boto3.dynamodb.conditions.Key if boto3 absent locally)
        fake_key_mod = mock.MagicMock()
        fake_key_mod.Key.return_value.eq.return_value = "PK=RADAR#ACTIVE"
        with mock.patch.dict(
            sys.modules,
            {"boto3": mock.MagicMock(), "boto3.dynamodb": mock.MagicMock(), "boto3.dynamodb.conditions": fake_key_mod},
        ):
            radar_resp = get_result_and_radar.handler(
                {"rawPath": "/api/radar", "requestContext": {"http": {"method": "GET"}}},
                None,
            )
        self.assertEqual(radar_resp["statusCode"], 200)
        radar = json.loads(radar_resp["body"])
        self.assertEqual(radar["total_alerts"], 1)
        self.assertEqual(radar["items"][0]["verdict"], "DANGER")
        radar_sk = radar["items"][0]["radar_sk"]
        self.assertTrue(radar_sk)

        # Delete that single radar entry and confirm empty
        with mock.patch.dict(
            sys.modules,
            {"boto3": mock.MagicMock(), "boto3.dynamodb": mock.MagicMock(), "boto3.dynamodb.conditions": fake_key_mod},
        ):
            del_resp = get_result_and_radar.handler(
                {
                    "rawPath": "/api/radar/delete",
                    "requestContext": {"http": {"method": "POST"}},
                    "body": json.dumps({"radar_sk": radar_sk}),
                },
                None,
            )
            self.assertEqual(del_resp["statusCode"], 200)
            after = json.loads(
                get_result_and_radar.handler(
                    {"rawPath": "/api/radar", "requestContext": {"http": {"method": "GET"}}},
                    None,
                )["body"]
            )
            self.assertEqual(after["total_alerts"], 0)

    def test_s3_screenshot_rekognition_pipeline(self) -> None:
        png_bytes = b"\x89PNG\r\n\x1a\nFAKE_PNG_PAYLOAD"
        s3_key = "uploads/shot001/Fake_WhatsApp_Wedding_Chat.png"
        self.s3.put_object(Bucket="tapsafe-quarantine-test", Key=s3_key, Body=png_bytes)

        out = s3_apk_dissector.handler(
            {
                "Records": [
                    {
                        "s3": {
                            "bucket": {"name": "tapsafe-quarantine-test"},
                            "object": {"key": s3_key},
                        }
                    }
                ]
            },
            None,
        )
        self.assertEqual(out["processed"], 1)
        res = json.loads(
            get_result_and_radar.handler(
                {
                    "rawPath": "/api/result/shot001",
                    "pathParameters": {"scan_id": "shot001"},
                    "requestContext": {"http": {"method": "GET"}},
                },
                None,
            )["body"]
        )
        self.assertEqual(res["detected_type"], "WHATSAPP_SCREENSHOT")
        self.assertEqual(res["verdict"], "DANGER")
        self.assertIn("Sharma_Wedding_Invite_2026.pdf.apk", res["ocr_text"])
        self.assertGreaterEqual(res["parse_ms"], 1)

    def test_presign_and_delete_input_validation(self) -> None:
        bad_size = presign_and_url_scan.handler(
            {
                "rawPath": "/api/presign",
                "requestContext": {"http": {"method": "POST"}},
                "body": json.dumps({"filename": "..", "size_bytes": "not-a-number"}),
            },
            None,
        )
        self.assertEqual(bad_size["statusCode"], 400)

        neg_size = presign_and_url_scan.handler(
            {
                "rawPath": "/api/presign",
                "requestContext": {"http": {"method": "POST"}},
                "body": json.dumps({"filename": "card.pdf", "size_bytes": -10}),
            },
            None,
        )
        self.assertEqual(neg_size["statusCode"], 400)

        dot_name = presign_and_url_scan.handler(
            {
                "rawPath": "/api/presign",
                "requestContext": {"http": {"method": "POST"}},
                "body": json.dumps({"filename": "..", "size_bytes": 100}),
            },
            None,
        )
        self.assertEqual(dot_name["statusCode"], 200)
        self.assertEqual(json.loads(dot_name["body"])["filename"], "uploaded_file")

        fake_key_mod = mock.MagicMock()
        with mock.patch.dict(
            sys.modules,
            {"boto3": mock.MagicMock(), "boto3.dynamodb": mock.MagicMock(), "boto3.dynamodb.conditions": fake_key_mod},
        ):
            bad_del = get_result_and_radar.handler(
                {
                    "rawPath": "/api/radar/delete",
                    "requestContext": {"http": {"method": "POST"}},
                    "body": "{invalid json",
                },
                None,
            )
            self.assertEqual(bad_del["statusCode"], 400)


if __name__ == "__main__":
    unittest.main()
