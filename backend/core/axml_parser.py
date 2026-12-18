"""
Pure-Python Android Binary XML (AXML) parser and DEX URL extractor.

Why this exists:
- An Android `.apk` is a ZIP archive.
- Inside it, `AndroidManifest.xml` is NOT plain text; Android compiles it into
  a compact binary format (AXML) with a String Pool and XML element chunks.
- This module reads those binary structures using only Python's standard
  `struct` and `re` libraries — ZERO code execution and ZERO heavy libraries.
"""

from __future__ import annotations

import re
import struct
from typing import Any

# Android AOSP ResourceTypes.h chunk type constants
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_STRING_POOL_UTF8_FLAG = 0x00000100
TYPE_STRING = 0x03

PERMISSION_RE = re.compile(r"android\.permission\.[A-Z0-9_]+")
URL_IN_BYTES_RE = re.compile(
    rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}"
)
IPV4_IN_BYTES_RE = re.compile(
    rb"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}"
    rb"(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?::[0-9]{2,5})?(?![0-9.])"
)

# Standard Android schema / harmless boilerplate URLs to ignore in DEX scans
BENIGN_URL_PREFIXES = (
    "http://schemas.android.com/",
    "https://schemas.android.com/",
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://ns.adobe.com/",
    "https://ns.adobe.com/",
    "http://xmlpull.org/",
    "https://developer.android.com/",
    "https://play.google.com/",
    "https://www.google.com/",
    "https://plus.google.com/",
    "http://localhost",
    "https://localhost",
)


def _decode_utf8_string(data: bytes, pos: int, limit: int) -> str:
    """Decode one UTF-8 entry from an Android ResStringPool."""
    if pos >= limit:
        return ""
    # Skip UTF-16 character length (1 or 2 bytes)
    b0 = data[pos]
    pos += 1
    if b0 & 0x80:
        pos += 1
    if pos >= limit:
        return ""
    # Read UTF-8 byte length (1 or 2 bytes)
    b0 = data[pos]
    pos += 1
    if b0 & 0x80:
        if pos >= limit:
            return ""
        b1 = data[pos]
        pos += 1
        byte_len = ((b0 & 0x7F) << 8) | b1
    else:
        byte_len = b0
    end = min(pos + byte_len, limit)
    return data[pos:end].decode("utf-8", errors="replace")


def _decode_utf16_string(data: bytes, pos: int, limit: int) -> str:
    """Decode one UTF-16LE entry from an Android ResStringPool."""
    if pos + 2 > limit:
        return ""
    u0 = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if u0 & 0x8000:
        if pos + 2 > limit:
            return ""
        u1 = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        char_len = ((u0 & 0x7FFF) << 16) | u1
    else:
        char_len = u0
    end = min(pos + char_len * 2, limit)
    return data[pos:end].decode("utf-16le", errors="replace")


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    """Parse an Android RES_STRING_POOL_TYPE (0x0001) chunk into a list of strings."""
    chunk_end = min(chunk_start + chunk_size, len(data))
    if chunk_start + 28 > chunk_end:
        return []

    (
        _chunk_type,
        header_size,
        _total_size,
        string_count,
        _style_count,
        flags,
        strings_start,
        _styles_start,
    ) = struct.unpack_from("<HHI5I", data, chunk_start)

    # Guard against malformed / huge counts
    if string_count == 0 or string_count > 100_000:
        return []

    is_utf8 = bool(flags & RES_STRING_POOL_UTF8_FLAG)
    offsets_base = chunk_start + header_size
    pool_data_base = chunk_start + strings_start
    if pool_data_base >= chunk_end:
        return []

    strings: list[str] = []
    for i in range(string_count):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > chunk_end:
            break
        str_rel_offset = struct.unpack_from("<I", data, off_pos)[0]
        pos = pool_data_base + str_rel_offset
        if pos >= chunk_end:
            strings.append("")
            continue
        if is_utf8:
            strings.append(_decode_utf8_string(data, pos, chunk_end))
        else:
            strings.append(_decode_utf16_string(data, pos, chunk_end))
    return strings


def _get_str(strings: list[str], idx: int) -> str:
    if 0 <= idx < len(strings):
        return strings[idx]
    return ""


def parse_axml_manifest(manifest_bytes: bytes) -> dict[str, Any]:
    """
    Parse a binary AndroidManifest.xml (AXML) byte buffer.

    Returns:
        {
            "valid_axml": bool,
            "package_name": str,
            "permissions": list[str],   # sorted unique android.permission.*
            "components": list[str],    # suspicious receivers/services if found
            "string_count": int,
        }
    """
    result: dict[str, Any] = {
        "valid_axml": False,
        "package_name": "",
        "permissions": [],
        "components": [],
        "intent_actions": [],
        "string_count": 0,
    }

    if len(manifest_bytes) < 8:
        return result

    top_type, top_header_size, top_size = struct.unpack_from("<HHI", manifest_bytes, 0)
    if top_type != RES_XML_TYPE or top_header_size < 8:
        # Fallback: maybe plain-text XML or unusual manifest — scan safely for permission strings
        fallback_text = manifest_bytes.decode("latin-1", errors="ignore")
        result["permissions"] = sorted(set(PERMISSION_RE.findall(fallback_text)))
        return result

    result["valid_axml"] = True
    limit = min(top_size, len(manifest_bytes)) if top_size >= 8 else len(manifest_bytes)

    strings: list[str] = []
    declared_permissions: set[str] = set()
    components: set[str] = set()
    intent_actions: set[str] = set()
    package_name = ""

    offset = top_header_size
    while offset + 8 <= limit:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from(
            "<HHI", manifest_bytes, offset
        )
        if chunk_size < 8 or offset + chunk_size > len(manifest_bytes):
            break

        if chunk_type == RES_STRING_POOL_TYPE and not strings:
            strings = _parse_string_pool(manifest_bytes, offset, chunk_size)
            result["string_count"] = len(strings)

        elif chunk_type == RES_XML_START_ELEMENT_TYPE and strings:
            # ResXMLTree_node header (chunk_header_size, typically 16)
            # followed by ResXMLTree_attrExt (20 bytes)
            ext_off = offset + chunk_header_size
            if ext_off + 20 <= offset + chunk_size:
                (
                    _ns_idx,
                    name_idx,
                    attr_start,
                    attr_size,
                    attr_count,
                    _id_idx,
                    _class_idx,
                    _style_idx,
                ) = struct.unpack_from("<iiHHHHHH", manifest_bytes, ext_off)

                tag_name = _get_str(strings, name_idx)
                attrs_base = ext_off + attr_start
                elem_attrs: dict[str, str] = {}

                if attr_size >= 20 and attr_count <= 256:
                    for a in range(attr_count):
                        a_off = attrs_base + a * attr_size
                        if a_off + 20 > offset + chunk_size:
                            break
                        (
                            _a_ns,
                            a_name_idx,
                            a_raw_idx,
                            _tv_size,
                            _tv_res0,
                            tv_type,
                            tv_data,
                        ) = struct.unpack_from("<iiiHBBI", manifest_bytes, a_off)

                        attr_key = _get_str(strings, a_name_idx)
                        attr_val = _get_str(strings, a_raw_idx)
                        if not attr_val and tv_type == TYPE_STRING:
                            attr_val = _get_str(strings, tv_data)
                        if attr_key:
                            elem_attrs[attr_key] = attr_val

                if tag_name == "manifest" and elem_attrs.get("package"):
                    package_name = elem_attrs["package"]
                elif tag_name in ("uses-permission", "uses-permission-sdk-23"):
                    perm = elem_attrs.get("name", "")
                    if perm:
                        declared_permissions.add(perm)
                elif tag_name in ("service", "receiver"):
                    comp_perm = elem_attrs.get("permission", "")
                    comp_name = elem_attrs.get("name", "")
                    if comp_perm:
                        declared_permissions.add(comp_perm)
                    if comp_name:
                        components.add(f"{tag_name}:{comp_name}")
                elif tag_name == "action":
                    act_name = elem_attrs.get("name", "")
                    if act_name:
                        intent_actions.add(act_name)

        offset += chunk_size

    # Also harvest any android.permission.* and critical intent actions from string pool
    critical_intent_tokens = (
        "android.provider.Telephony.SMS_RECEIVED",
        "android.app.action.DEVICE_ADMIN_ENABLED",
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.NEW_OUTGOING_CALL",
    )
    for s in strings:
        if "android.permission." in s:
            for match in PERMISSION_RE.findall(s):
                declared_permissions.add(match)
        for token in critical_intent_tokens:
            if token in s:
                intent_actions.add(token)

    result["package_name"] = package_name
    result["permissions"] = sorted(declared_permissions)
    result["components"] = sorted(components)[:20]
    result["intent_actions"] = sorted(intent_actions)[:20]
    return result


def extract_urls_and_ips_from_dex(dex_bytes: bytes, max_items: int = 20) -> list[str]:
    """
    Scan raw classes.dex bytes (never executed!) for hardcoded HTTP(S) URLs
    and public IPv4 endpoints often used as scammer C2 / OTP-exfiltration servers.
    """
    found: list[str] = []
    seen: set[str] = set()

    for raw_url in URL_IN_BYTES_RE.findall(dex_bytes):
        url = raw_url.decode("ascii", errors="ignore").rstrip(".,;'\")>]}")
        lower = url.lower()
        if any(lower.startswith(prefix) for prefix in BENIGN_URL_PREFIXES):
            continue
        if url not in seen:
            seen.add(url)
            found.append(url)
            if len(found) >= max_items:
                return found

    for raw_ip in IPV4_IN_BYTES_RE.findall(dex_bytes):
        ip = raw_ip.decode("ascii", errors="ignore")
        host = ip.split(":")[0]
        # Skip loopback, unspecified, and private ranges
        if host.startswith(("0.", "127.", "10.", "192.168.", "169.254.")):
            continue
        # Avoid duplicate entry if this IP already appeared inside an HTTP(S) URL
        if any(ip in existing or host in existing for existing in found):
            continue
        if ip not in seen:
            seen.add(ip)
            found.append(f"ip://{ip}")
            if len(found) >= max_items:
                return found

    return found
