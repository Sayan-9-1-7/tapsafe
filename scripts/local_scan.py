"""
Simple local CLI runner to test the static forensic scanner right on your laptop
before deploying to AWS.

Usage:
    python scripts/local_scan.py demo_assets/samples/Sharma_Wedding_Invite_2026.pdf.apk
    python scripts/local_scan.py --url "Namaste! Download wedding card: http://sharma-wedding.xyz/invite.pdf.apk"
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from core.apk_analyzer import analyze_file_bytes  # noqa: E402
from core.url_analyzer import analyze_url_or_message  # noqa: E402


def print_pretty(report: dict) -> None:
    print("=" * 68)
    print(f"  VERDICT    : {report['verdict']}  (Risk Score: {report['risk_score']}/100)")
    print(f"  TARGET     : {report['filename']}")
    print(f"  TYPE       : {report['detected_type']} | Lure: {report['lure_category']}")
    print(f"  SHA-256    : {report['sha256'][:24]}...")
    if report.get("package_name"):
        print(f"  PACKAGE    : {report['package_name']} (Valid AXML: {report.get('valid_axml')})")
    print("-" * 68)
    print(f"  SUMMARY    : {report['summary_en']}")

    if report.get("attack_chains"):
        print("\n  [3-STEP ATTACK CHAIN]")
        for step in report["attack_chains"]:
            print(f"   Step {step['step']} ({step['stage']}): {step['title']}")
            print(f"      -> {step['plain_english']}")

    if report.get("permission_details"):
        print("\n  [EXTRACTED ANDROID PERMISSIONS]")
        for p in report["permission_details"]:
            print(f"   - [{p['severity'].upper()}] {p['short_name']}: {p['label']}")

    if report.get("extracted_urls"):
        print("\n  [HARDCODED URLs / SERVERS FOUND]")
        for u in report["extracted_urls"]:
            print(f"   - {u}")

    if report.get("flags"):
        print("\n  [DETECTION FLAGS]")
        for f in report["flags"]:
            print(f"   - [{f['severity'].upper()}] {f['title']}: {f['detail']}")

    print("=" * 68)


def main() -> None:
    parser = argparse.ArgumentParser(description="TapSafe local forensic scanner")
    parser.add_argument("target", nargs="?", help="Path to file to scan")
    parser.add_argument("--url", help="WhatsApp URL or forwarded message to scan")
    parser.add_argument("--offline", action="store_true", help="Skip live RDAP/URLhaus calls")
    parser.add_argument("--json", action="store_true", help="Print raw JSON report")
    args = parser.parse_args()

    if args.url:
        report = analyze_url_or_message(args.url, live_lookup=not args.offline)
    elif args.target:
        p = pathlib.Path(args.target)
        if not p.exists():
            print(f"File not found: {p}", file=sys.stderr)
            sys.exit(1)
        report = analyze_file_bytes(p.read_bytes(), p.name)
    else:
        parser.print_help()
        sys.exit(1)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_pretty(report)


if __name__ == "__main__":
    main()
