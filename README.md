# TapSafe — Zero-Execution Cloud Forensic Sandbox for WhatsApp `.apk`, Screenshot & Link Scams

> **Dissect suspicious festive WhatsApp invites, screenshots, and links in AWS before parents or elders ever tap *Install*.**

Built for **Winter Hacks 2026** | Serverless AWS Architecture (`ap-south-1`, Mumbai) | Zero Third-Party Python Dependencies

---

## The Problem

Across India, festive seasons and wedding months trigger massive waves of WhatsApp scams targeting parents, seniors, and family groups:
- Fake wedding invitations (`Sharma_Wedding_Invite_2026.pdf.apk`) and cashback vouchers (`NewYear_Cashback_Gift_2027.apk`) that are actually **Android spyware installers** disguised as PDFs.
- Forwarded **WhatsApp chat screenshots** pushing urgent KYC/account-block lures, AnyDesk remote-access traps, or fake "Digital Arrest" threats.
- Lookalike/punycode phishing URLs (`http://xn--sharma-wedding.xyz/...`) that steal bank SMS OTPs and hijack UPI apps (PhonePe, Google Pay, Paytm, YONO SBI, BHIM).

Existing antivirus tools are either too technical for non-technical parents, fail on newly minted burner APKs, or don't explain threats in plain Hindi/Bengali with actionable Indian emergency steps (**Cyber Helpline 1930** & **Sanchar Saathi Chakshu**).

---

## What TapSafe Does

TapSafe inspects suspicious files, screenshots, and links **strictly statically in an isolated AWS cloud sandbox — with zero code execution**:

1. **File Forensic Dissector (`.apk`, `.pdf.apk`, `.pdf`, `.zip`):**
   - Verifies true **magic bytes** (`%PDF-`, `PK`, `MZ`) to expose APKs masquerading as PDFs without false-positiving on genuine PDFs.
   - Parses compiled binary **`AndroidManifest.xml` (AXML)** in pure Python to extract dangerous permissions (`RECEIVE_SMS`, `READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`, `READ_CONTACTS`) and stealth broadcast receivers (`Telephony.SMS_RECEIVED`, `DEVICE_ADMIN_ENABLED`).
   - Parses **Dalvik `classes.dex` binary string tables** (ULEB128) in memory to detect Telegram Bot OTP exfiltration (`api.telegram.org/bot...`), external Firebase DBs, spyware APIs (`SmsManager`, `performGlobalAction`, `DexClassLoader`), and hardcoded Indian UPI target package names.
   - Inspects **APK signing certificates** (`META-INF/*.RSA/.DSA/.EC`) to flag unsigned or debug-signed packages.
2. **WhatsApp Screenshot OCR Scanner (`.png`, `.jpg`):**
   - Parents rarely dig into `WhatsApp Documents` for an `.apk`—they take a screenshot. TapSafe sends the quarantined image directly to **Amazon Rekognition (`DetectText`)** and scores visible `.pdf.apk` attachments, phishing URLs, AnyDesk traps, KYC panic, and Digital Arrest language.
3. **Instant Link & Forwarded Message Scanner:**
   - Detects punycode homoglyphs, raw IPs, high-risk TLDs, URL shorteners, and Indian banking/government brand impersonation, enriched live with **RDAP domain age** and **abuse.ch URLhaus** malware intel.
4. **Parent-Friendly Output & Viral Campaign Radar:**
   - **Animated Interactive Android Phone Replay:** Visually demonstrates the 3-step theft chain (*Bait → Silent OTP Hijack → UPI Drain & Contact Spread*) using the actual extracted indicators—without executing a single byte.
   - **Multilingual Warnings & Spoken Voice Alerts:** Plain-language English, **Hindi**, and **Bengali** alerts with **Amazon Polly** (`Kajal` Neural / `Aditi`) MP3 audio stored in a private 24h S3 Audio bucket (plus browser `SpeechSynthesis` fallback for Bengali).
   - **Shareable Bilingual WhatsApp Warning Card (PNG)** & **1-Click 1930 / Chakshu Evidence Export**.
   - **Live Recent Scams Radar:** Deduplicates viral scam waves by SHA-256 and atomically tracks sightings in DynamoDB.

---

## Where AWS Fits (Serverless Architecture)

TapSafe uses **7 AWS services** orchestrated via **AWS SAM** (`template.yaml`) in `ap-south-1` (Mumbai):

```mermaid
flowchart LR
    Browser["Static Web App\n(HTML / CSS / Vanilla JS)"]
    APIGW["Amazon API Gateway\n(HTTP API)"]
    L1["AWS Lambda 1\nPresign & URL Scan"]
    S3Q["Amazon S3 Quarantine\n(AES-256 • Private • 24h Auto-Delete)"]
    L2["AWS Lambda 2\nEvent-Driven Dissector\n(Pure Python 3.12)"]
    REK["Amazon Rekognition\n(DetectText OCR)"]
    TRN["Amazon Translate\n(+ Dynamic hi/bn Fallback)"]
    POL["Amazon Polly\n(hi-IN & en-IN MP3)"]
    S3A["Amazon S3 Audio\n(Private • 24h Auto-Delete)"]
    DDB["Amazon DynamoDB\n(Single-Table + TTL + Atomic Counters)"]
    L3["AWS Lambda 3\nResult Poller & Live Radar"]

    Browser -- "1. POST /api/presign" --> APIGW --> L1
    L1 -- "PENDING ticket" --> DDB
    Browser -- "2. Direct S3 Pre-signed PUT (max 15 MB)" --> S3Q
    S3Q -- "3. S3 ObjectCreated Event" --> L2
    L2 -. "Screenshots" .-> REK
    L2 --> TRN
    L2 --> POL --> S3A
    L2 -- "4. Report + Atomic SHA-256 Counter" --> DDB
    Browser -- "5. Poll /api/result/{id} & /api/radar" --> APIGW --> L3
    L3 --> DDB
    L3 -- "Pre-signed GET MP3" --> S3A
```

| AWS Service | Role in TapSafe |
| :--- | :--- |
| **Amazon API Gateway (HTTP API)** | Public HTTPS endpoints (`/api/presign`, `/api/scan-url`, `/api/result/{scan_id}`, `/api/radar`, `/api/radar/delete`, `/api/health`) with CORS |
| **Amazon S3 (Quarantine & Audio Buckets)** | Strictly private (`BlockPublicAccess`, AES-256) buckets with **24-hour Lifecycle auto-deletion**; browser uploads directly via 5-minute SigV4 pre-signed PUT URLs |
| **AWS Lambda (3 Python 3.12 Functions)** | Event-driven `ObjectCreated` static dissector + API handlers with **zero third-party pip dependencies** (`backend/requirements.txt` uses only Python stdlib + built-in `boto3`) |
| **Amazon Rekognition (`DetectText`)** | Server-side OCR directly on quarantined S3 WhatsApp screenshots |
| **Amazon Translate** | Translates plain-English safety warnings into Hindi (`hi`) and Bengali (`bn`), with a dynamic forensic-aware fallback when account SCPs restrict Translate |
| **Amazon Polly** | Synthesizes spoken Hindi (`hi-IN`, Neural `Kajal`) & Indian English (`en-IN`) MP3 voice alerts for parents and seniors |
| **Amazon DynamoDB (Single-Table)** | Stores `SCAN#<id>` reports (7-day TTL), atomic viral wave counters (`PK=HASH#<sha256>`, `ADD scan_count 1`), and deduplicated `RADAR#ACTIVE` feed (14-day TTL) |

---

## Security & Zero-Execution Guarantees

- **Zero Execution:** Uploaded APKs and DEX bytecode are never executed, emulated, or installed.
- **Zip-Slip & ZIP-Bomb Protection:** Archives are read strictly in memory via `zipfile.ZipFile(io.BytesIO(...))` with hard memory caps (`15 MB` upload limit, `2 MB` manifest cap, `2 MB` DEX scan cap, `5,000` ZIP entry cap).
- **Privacy by Default:** Both S3 buckets block all public access, encrypt at rest (`AES256`), and auto-delete files after 24 hours via S3 Lifecycle Rules; DynamoDB records auto-expire via TTL.
- **100% Harmless Demo Assets:** The sample files in `frontend/demos/` (and generated by `demo_assets/generate_demo_samples.py`) are synthetic, spec-compliant ZIP/AXML/DEX/PNG/PDF structures containing **zero executable bytecode or real malware**.

---

## Project Structure

```text
tapsafe/
├── template.yaml                  # AWS SAM Infrastructure-as-Code (7 AWS services)
├── backend/
│   ├── requirements.txt           # Zero external dependencies (Python 3.12 stdlib + boto3)
│   ├── core/
│   │   ├── apk_analyzer.py        # Magic bytes, ZIP/APK/PDF forensics, risk scoring, 3-step chains
│   │   ├── axml_parser.py         # Pure-Python Android Binary XML (AXML) parser
│   │   ├── dex_and_cert_parser.py # Dalvik DEX ULEB128 string pool + META-INF cert inspector
│   │   ├── screenshot_analyzer.py # WhatsApp screenshot OCR scam & Digital Arrest scorer
│   │   ├── url_analyzer.py        # Phishing URL rules + live RDAP & URLhaus threat intel
│   │   └── aws_enricher.py        # DynamoDB Single-Table, Translate + fallback, Polly, S3 presign
│   └── lambdas/
│       ├── presign_and_url_scan.py
│       ├── s3_apk_dissector.py
│       └── get_result_and_radar.py
├── frontend/
│   ├── index.html                 # Obsidian dark/light UI, interactive phone replay, WhatsApp card
│   ├── styles.css
│   ├── config.js                  # Configurable API_BASE_URL (points to live AWS API Gateway)
│   ├── app.js                     # Upload flow, 4-stage pipeline, Polly audio, canvas PNG export
│   └── demos/                     # 1-click harmless synthetic demo assets
├── demo_assets/
│   └── generate_demo_samples.py   # Reproducible generator for harmless demo APK/PDF/PNG samples
├── scripts/
│   ├── local_server.py            # Local preview server mirroring all API routes
│   ├── local_scan.py              # CLI static scanner for offline testing
│   └── verify_live_aws.py         # End-to-end smoke test against live AWS API Gateway
└── tests/
    ├── test_core.py               # Unit tests (AXML, DEX, PDF regression, URL, OCR, DOM integrity)
    └── test_lambdas.py            # Mocked E2E tests for all 3 AWS Lambda handlers
```

---

## Quick Start

### 1. Run the Automated Test Suite (Offline, Zero AWS Credentials Required)
```bash
python -m unittest discover -s tests -v
```

### 2. Run the Web App Locally
```bash
python scripts/local_server.py
```
Then open `http://127.0.0.1:8000` in your browser.
- By default, `frontend/config.js` points to the live deployed AWS Mumbai API Gateway (`ap-south-1`).
- To run 100% offline against the local Python server instead, set `API_BASE_URL: ""` in `frontend/config.js`.

### 3. Deploy Your Own Stack to AWS (AWS SAM)
```bash
sam build
sam deploy --guided --region ap-south-1
```
Copy the output `ApiBaseUrl` into `frontend/config.js`, then verify every live AWS integration end-to-end:
```bash
python scripts/verify_live_aws.py
```

### 4. CLI Static Dissection (Optional)
```bash
python scripts/local_scan.py frontend/demos/Sharma_Wedding_Invite_2026.pdf.apk
python scripts/local_scan.py --url "Open card: http://xn--sharma-wedding.xyz/invite.pdf.apk"
```

---

## License & Disclaimer
Built for educational and public cyber-safety purposes during Winter Hacks 2026. If you or a family member suspect financial cyber fraud in India, call **1930** immediately or report at [sancharsaathi.gov.in](https://sancharsaathi.gov.in/) and [cybercrime.gov.in](https://cybercrime.gov.in/).
