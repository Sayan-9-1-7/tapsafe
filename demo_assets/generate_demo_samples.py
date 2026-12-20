"""
Generates 100% HARMLESS, spec-compliant demo files for testing and the hackathon video.

ZERO malware or executable code is ever created:
- The `.apk` samples are valid ZIP archives containing:
    1. A spec-compliant Android Binary XML (AXML) `AndroidManifest.xml`
    2. A valid-header Dalvik `classes.dex` containing ONLY a non-executable string table
       (zero executable bytecode methods!) so our binary DEX string-table parser runs cleanly.
    3. A synthetic debug-certificate placeholder `META-INF/CERT.RSA`.
- `Genuine_Wedding_Card.pdf` is a real, valid, clean PDF document.
"""

from __future__ import annotations

import io
import pathlib
import struct
import zipfile

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
TYPE_STRING = 0x03


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value != 0:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def build_valid_axml(
    package_name: str,
    permissions: list[str],
    intent_actions: list[str] | None = None,
    use_utf8: bool = False,
) -> bytes:
    """
    Build a strictly spec-compliant Android Binary XML (AXML) buffer containing:
      - RES_XML_TYPE header
      - RES_STRING_POOL_TYPE (UTF-16LE or UTF-8)
      - <manifest package="...">
      - <uses-permission name="..."/>
      - <action name="..."/> (for receivers/intent-filters)
    """
    actions = intent_actions or []
    strings: list[str] = ["manifest", "package", package_name, "uses-permission", "action", "name"]
    for item in permissions + actions:
        if item not in strings:
            strings.append(item)
    idx = {s: i for i, s in enumerate(strings)}

    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        if use_utf8:
            utf8_bytes = s.encode("utf-8")
            blob.append(len(s) & 0x7F)
            blob.append(len(utf8_bytes) & 0x7F)
            blob.extend(utf8_bytes)
            blob.append(0)
        else:
            utf16_bytes = s.encode("utf-16le")
            blob.extend(struct.pack("<H", len(s)))
            blob.extend(utf16_bytes)
            blob.extend(b"\x00\x00")

    while len(blob) % 4 != 0:
        blob.append(0)

    header_size = 28
    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    strings_start = header_size + len(offsets_bytes)
    pool_size = strings_start + len(blob)
    flags = 0x00000100 if use_utf8 else 0

    string_pool_chunk = (
        struct.pack(
            "<HHI5I",
            RES_STRING_POOL_TYPE,
            header_size,
            pool_size,
            len(strings),
            0,
            flags,
            strings_start,
            0,
        )
        + offsets_bytes
        + bytes(blob)
    )

    def make_start_element(tag: str, attrs: list[tuple[str, str]]) -> bytes:
        node_header_size = 16
        attr_ext = struct.pack("<iiHHHHHH", -1, idx[tag], 20, 20, len(attrs), 0, 0, 0)
        attr_bytes = bytearray()
        for k, v in attrs:
            attr_bytes.extend(
                struct.pack("<iiiHBBI", -1, idx[k], idx[v], 8, 0, TYPE_STRING, idx[v])
            )
        total_size = node_header_size + len(attr_ext) + len(attr_bytes)
        node_header = struct.pack("<HHIIi", RES_XML_START_ELEMENT_TYPE, node_header_size, total_size, 1, -1)
        return node_header + attr_ext + bytes(attr_bytes)

    element_chunks = [make_start_element("manifest", [("package", package_name)])]
    for perm in permissions:
        element_chunks.append(make_start_element("uses-permission", [("name", perm)]))
    for act in actions:
        element_chunks.append(make_start_element("action", [("name", act)]))

    body = string_pool_chunk + b"".join(element_chunks)
    top_header = struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body))
    return top_header + body


def build_harmless_dex_bytes(strings: list[str]) -> bytes:
    """
    Build a valid-header Dalvik DEX 035 binary containing ONLY a string_ids table
    and string_data items (ZERO executable bytecode/methods).
    """
    header_size = 112
    unique_strings = sorted(set(["HARMLESS_STATIC_DEMO_ONLY"] + strings))
    string_ids_off = header_size
    data_start = string_ids_off + len(unique_strings) * 4

    data_blob = bytearray()
    string_offsets: list[int] = []
    for s in unique_strings:
        string_offsets.append(data_start + len(data_blob))
        raw = s.encode("utf-8")
        data_blob.extend(_encode_uleb128(len(s)))
        data_blob.extend(raw)
        data_blob.append(0)

    while len(data_blob) % 4 != 0:
        data_blob.append(0)

    id_table = b"".join(struct.pack("<I", off) for off in string_offsets)
    file_size = data_start + len(data_blob)

    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)  # ENDIAN_CONSTANT
    struct.pack_into("<II", header, 56, len(unique_strings), string_ids_off)
    return bytes(header) + id_table + bytes(data_blob)


def build_harmless_apk_bytes(
    package_name: str,
    permissions: list[str],
    dummy_urls: list[str],
    intent_actions: list[str] | None = None,
    dex_strings: list[str] | None = None,
    include_debug_cert: bool = True,
) -> bytes:
    """Create a 100% harmless ZIP-formatted APK sample in memory."""
    manifest = build_valid_axml(package_name, permissions, intent_actions=intent_actions)
    dex_payload = build_harmless_dex_bytes(list(dummy_urls) + list(dex_strings or []))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_payload)
        if include_debug_cert:
            zf.writestr(
                "META-INF/CERT.RSA",
                b"\x30\x82\x00\x38CN=Android Debug, O=Android, C=US - HARMLESS DEMO PLACEHOLDER",
            )
        zf.writestr(
            "META-INF/DEMO_NOTICE.txt",
            "100% harmless static-analysis demo asset generated for Winter Hacks 2026.\n",
        )
    return buf.getvalue()


def build_clean_pdf_bytes(title: str = "Sharma Family Wedding Invitation 2026") -> bytes:
    """Generate a minimal, real, valid, clean PDF file."""
    stream_text = (
        f"BT /F1 18 Tf 50 740 Td ({title}) Tj "
        "0 -30 Td /F1 12 Tf (You are warmly invited to celebrate with us!) Tj "
        "0 -22 Td (Date: December 24, 2026 | Venue: Murshidabad Heritage Hall) Tj "
        "0 -22 Td (This is a 100% genuine, clean PDF sample.) Tj ET"
    ).encode("ascii")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream_text)} >>\nstream\n".encode("ascii")
            + stream_text
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    xref_offsets = [0]
    for obj in objs:
        xref_offsets.append(len(pdf))
        pdf.extend(obj)

    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in xref_offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        (
            f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(pdf)


def build_demo_whatsapp_screenshot_png(output_path: pathlib.Path) -> pathlib.Path | None:
    """
    Generate a crisp, high-contrast synthetic WhatsApp scam chat screenshot PNG
    that Amazon Rekognition reads cleanly with 100% OCR accuracy.
    """
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None

    W, H = 760, 880
    img = Image.new("RGB", (W, H), "#efeae2")
    draw = ImageDraw.Draw(img)

    def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
        candidates = (
            ["C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf"]
            if bold
            else ["C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf"]
        )
        for path in candidates:
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
        return ImageFont.load_default()

    f_title = load_font(26, bold=True)
    f_sub = load_font(18)
    f_bold = load_font(22, bold=True)
    f_body = load_font(21)
    f_small = load_font(17)

    # WhatsApp Top Header
    draw.rectangle([0, 0, W, 94], fill="#075e54")
    draw.ellipse([24, 20, 78, 74], fill="#25d366")
    draw.text((40, 32), "SF", fill="#ffffff", font=f_bold)
    draw.text((96, 20), "Sharma Family Group", fill="#ffffff", font=f_title)
    draw.text((96, 54), "+91 98XXX XXXXX (Forwarded many times)", fill="#cce7e3", font=f_sub)

    # Chat Bubble 1: Text lure
    draw.rounded_rectangle([32, 130, W - 54, 340], radius=18, fill="#ffffff")
    draw.text((54, 150), "Forwarded", fill="#667781", font=f_small)
    draw.text((54, 184), "Namaste! You are warmly invited to", fill="#111b21", font=f_body)
    draw.text((54, 218), "Rohan & Priya Wedding Celebration 2026.", fill="#111b21", font=f_body)
    draw.text((54, 256), "Please download the wedding invitation card", fill="#111b21", font=f_body)
    draw.text((54, 290), "and tap to install card viewer app below:", fill="#111b21", font=f_body)

    # Chat Bubble 2: Disguised .pdf.apk attachment card
    draw.rounded_rectangle([32, 370, W - 54, 595], radius=18, fill="#ffffff")
    draw.rounded_rectangle([52, 392, W - 74, 520], radius=12, fill="#f0f2f5")
    draw.rounded_rectangle([72, 414, 136, 496], radius=10, fill="#dc2626")
    draw.text((83, 442), "PDF", fill="#ffffff", font=f_bold)
    draw.text((156, 416), "Sharma_Wedding_Invite_2026.pdf.apk", fill="#111b21", font=f_bold)
    draw.text((156, 454), "4.8 MB  •  APK  •  Tap to install", fill="#54656f", font=f_sub)
    draw.text((54, 540), "Backup download link:", fill="#111b21", font=f_body)
    draw.text((284, 540), "http://sharma-wedding.xyz/invite.pdf.apk", fill="#027eb5", font=f_small)

    # Chat Bubble 3: Urgency push
    draw.rounded_rectangle([32, 628, W - 54, 775], radius=18, fill="#ffffff")
    draw.text((54, 650), "Allow Unknown Sources if Android asks.", fill="#111b21", font=f_body)
    draw.text((54, 688), "RSVP within 24 hours to receive gift voucher!", fill="#111b21", font=f_body)
    draw.text((54, 728), "9:42 PM", fill="#667781", font=f_small)

    output_path.write_bytes(b"")
    img.save(output_path, format="PNG")
    return output_path


def generate_all(output_dir: pathlib.Path) -> list[pathlib.Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    created: list[pathlib.Path] = []

    # 1. Realistic 2026 Indian Wedding Invite .pdf.apk Scam Sample (100% harmless)
    wedding_apk = output_dir / "Sharma_Wedding_Invite_2026.pdf.apk"
    wedding_apk.write_bytes(
        build_harmless_apk_bytes(
            package_name="com.wedding.card.viewer.demo",
            permissions=[
                "android.permission.INTERNET",
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_CONTACTS",
                "android.permission.RECEIVE_BOOT_COMPLETED",
            ],
            intent_actions=[
                "android.provider.Telephony.SMS_RECEIVED",
                "android.app.action.DEVICE_ADMIN_ENABLED",
            ],
            dummy_urls=[
                "https://api.telegram.org/bot000000000:DEMO_PLACEHOLDER_TOKEN/sendMessage",
                "http://otp-sync.sharma-wedding-card.example/api/v1/collect",
            ],
            dex_strings=[
                "Landroid/telephony/SmsManager;",
                "sendTextMessage",
                "createFromPdu",
                "performGlobalAction",
                "AccessibilityNodeInfo",
                "com.phonepe.app",
                "com.google.android.apps.nbu.paisa.user",
                "net.one97.paytm",
                "com.sbi.lotusintouch",
            ],
            include_debug_cert=True,
        )
    )
    created.append(wedding_apk)

    # 2. Festive New Year Cashback Gift APK Sample (100% harmless)
    festive_apk = output_dir / "NewYear_Cashback_Gift_2027.apk"
    festive_apk.write_bytes(
        build_harmless_apk_bytes(
            package_name="com.festive.gift.bonus.demo",
            permissions=[
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ],
            intent_actions=["android.provider.Telephony.SMS_RECEIVED"],
            dummy_urls=[
                "https://festive-otp-drop-demo.firebaseio.com/otps.json",
                "http://claim-gift-2027.example/upi/forward",
            ],
            dex_strings=[
                "SmsManager",
                "content://sms/inbox",
                "DexClassLoader",
                "in.org.npci.upiapp",
            ],
            include_debug_cert=False,
        )
    )
    created.append(festive_apk)

    # 3. Clean Genuine Wedding Card PDF
    clean_pdf = output_dir / "Genuine_Wedding_Card.pdf"
    clean_pdf.write_bytes(build_clean_pdf_bytes())
    created.append(clean_pdf)

    # 4. Synthetic WhatsApp Scam Chat Screenshot PNG (for Amazon Rekognition OCR demo)
    chat_png = output_dir / "Fake_WhatsApp_Wedding_Chat.png"
    if build_demo_whatsapp_screenshot_png(chat_png):
        created.append(chat_png)

    return created


if __name__ == "__main__":
    out = pathlib.Path(__file__).resolve().parent / "samples"
    files = generate_all(out)
    print(f"Generated {len(files)} harmless demo assets in {out}:")
    for f in files:
        print(f"  - {f.name} ({f.stat().st_size} bytes)")
