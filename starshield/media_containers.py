#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Structural RIFF/WebP (RFC 9649) & ISO BMFF MP4/MOV (ISO/IEC 14496-12) Container Inspector
(`starshield.media_containers`).

Pure Python >= 3.10 standard library (zero third-party dependencies):
  1. RIFF/WebP framing: verifies `RIFF....WEBP` header, enforces exact 10-byte unique first-chunk
     `VP8X` extended flags/canvas dimensions, iterates chunks with strict even-byte zero-padding,
     parses `ICCP` ISO 15076-1 headers, cross-checks `VP8X` flags against observed chunks, and
     observes `EXIF` / `XMP ` tool cues.
  2. ISO BMFF MP4/MOV box tree: verifies `ftyp`/`moov` structure, walks container boxes with
     bounded depth (`<= 16`) and node budgets (`<= 4096`), handles 32-bit, 64-bit `largesize`,
     `size == 0`, `uuid` extended boxes (Adobe XMP UUID), FullBox vs QuickTime `meta`, `mvhd`/`tkhd`
     Mac-epoch (`1904`) UTC timestamps, Pascal/C `hdlr` names, and `udta`/`meta`/`ilst`/`©too`/`©swr`
     UTF-8 `data` encoder tags.

Epistemic Discipline:
  - Emits strictly `OBSERVED` / `DERIVED` structural cues plus mandatory `alternative_explanations`.
  - Never claims standalone proof of forgery or manipulation.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import struct
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from starshield import __version__
from starshield.image_containers import _parse_icc_profile_bytes
from starshield.ioc_validators import DEFAULT_EPHEMERAL_SALT, get_active_hmac_callable
from starshield.leveldb_log import sanitize_utf8_str

MAX_MEDIA_CHUNKS = 2048
MAX_BOX_DEPTH = 16
MAX_BOX_COUNT = 4096
MAX_MEDIA_ERRORS = 128
MAX_ICC_PROFILES = 16
MAX_TOOL_CUES = 16
MAX_ENCODER_TAGS = 16

_MAC_EPOCH_UTC = datetime(1904, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
_ADOBE_XMP_UUID = bytes.fromhex("be7acfcb97a942e89c71999491e3afac")

_ISO_CONTAINER_BOXES = frozenset({"moov", "trak", "mdia", "minf", "stbl", "udta", "edts", "dinf", "ilst"})
_ISO_FULLBOX_CONTAINERS = frozenset({"meta"})
_ISO_TOP_LEVEL_MAGIC = frozenset({b"ftyp", b"moov", b"mdat", b"wide", b"free", b"styp", b"skip", b"pnot"})
_QT_META_CHILDREN = frozenset({b"hdlr", b"ilst", b"keys", b"pitm", b"xml ", b"free", b"skip", b"mhdr", b"dinf", b"iinf", b"iloc", b"iprp"})

_STANDARD_WEBP_FOURCCS = frozenset({"VP8X", "VP8 ", "VP8L", "ALPH", "ANIM", "ANMF", "ICCP", "EXIF", "XMP "})
_STANDARD_ISO_BOXES = frozenset(
    {
        "ftyp", "styp", "moov", "mdat", "free", "skip", "wide", "pnot", "uuid", "meta",
        "mvhd", "trak", "tkhd", "edts", "elst", "mdia", "mdhd", "hdlr", "minf", "vmhd",
        "smhd", "dinf", "dref", "stbl", "stsd", "stts", "stsc", "stsz", "stco", "co64",
        "udta", "ilst", "keys", "moof", "mfhd", "traf", "tfhd", "trun", "sidx", "mvex",
    }
)
_STANDARD_ISO_BRANDS = frozenset(
    {
        "isom", "iso2", "iso3", "iso4", "iso5", "iso6", "mp41", "mp42", "mp71", "avc1",
        "hvc1", "hev1", "av01", "M4V ", "M4A ", "M4B ", "M4P ", "qt  ", "3gp4", "3gp5",
        "3gp6", "3g2a", "heic", "heix", "mif1", "msf1", "dash", "cmfc", "msdh", "msix",
    }
)
_STANDARD_HANDLER_TYPES = frozenset({"vide", "soun", "hint", "meta", "mdir", "text", "sbtl", "subt", "tmcd", "auxv"})

_TOOL_CUE_RE = re.compile(
    r"(Adobe\s+Photoshop|Adobe\s+Premiere|After\s+Effects|Illustrator|GIMP|FFmpeg|Lavf[0-9.]+|"
    r"HandBrake|CapCut|DaVinci\s+Resolve|Apple\s+QuickTime|iMovie|Canva|ImageMagick|Pillow|libwebp)",
    re.IGNORECASE,
)

MEDIA_ALTERNATIVE_EXPLANATIONS: List[str] = [
    "Benign platform transcoding (WhatsApp, WeChat, Telegram, X, CDN optimization) routinely re-muxes MP4/MOV/WebP containers and overwrites encoder tags (e.g., Lavf/FFmpeg) and creation timestamps.",
    "Camera/OS export pipelines (iOS Photos, Android Gallery, macOS QuickTime, browser screenshots) strip or reset `mvhd`/`tkhd` metadata to 1904-01-01 (epoch zero) or export time without tampering.",
    "Presence of editing software tags (Photoshop, Premiere, FFmpeg, GIMP) indicates container processing history and does not by itself establish deceptive intent or content fabrication.",
]


def _mac_seconds_to_utc(sec: int) -> str | None:
    if sec <= 0 or sec > 0xFFFFFFFF * 4:
        return None
    try:
        dt = _MAC_EPOCH_UTC + timedelta(seconds=sec)
        if dt.year < 1970 or dt.year > 2150:
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def _extract_tool_cues(raw: bytes, cap: int = 8) -> List[str]:
    text = sanitize_utf8_str(raw[:65536].decode("utf-8", errors="ignore"))
    found = []
    seen = set()
    for m in _TOOL_CUE_RE.finditer(text):
        val = m.group(0).strip()
        key = val.lower()
        if key not in seen:
            seen.add(key)
            found.append(val)
            if len(found) >= cap:
                break
    return found


def _append_capped(target: List[str], item: str, cap: int) -> None:
    if len(target) < cap:
        target.append(item)


def _decode_qt_or_c_string(raw: bytes) -> str:
    """Decode either a QuickTime 1-byte length-prefixed Pascal string or a C null-terminated UTF-8 string."""
    if not raw:
        return ""
    if 1 <= raw[0] < len(raw):
        p_len = raw[0]
        cand = raw[1 : 1 + p_len]
        if all(0x20 <= b <= 0x7E for b in cand):
            return cand.decode("ascii")
    cleaned = sanitize_utf8_str(raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore"))
    return "".join(ch for ch in cleaned if ord(ch) >= 0x20).strip()


def _extract_ilst_utf8_payload(raw_slice: bytes) -> str | None:
    """Extract UTF-8 string from an Apple `ilst` `data` child atom (type_indicator == 1) or QuickTime udta atom."""
    if len(raw_slice) >= 16 and raw_slice[4:8] == b"data":
        # Standard Apple ilst child box: [size:u32]['data'][type:u32][locale:u32][payload]
        type_ind = struct.unpack(">I", raw_slice[8:12])[0]
        if type_ind != 1:
            return None
        text_bytes = raw_slice[16:]
        cleaned = sanitize_utf8_str(text_bytes.decode("utf-8", errors="ignore"))
        cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20).strip()
        return cleaned[:120] if cleaned else None
    if len(raw_slice) >= 4:
        # Classic QuickTime udta international text atom: [text_len:u16][lang:u16][text]
        qt_len = struct.unpack(">H", raw_slice[:2])[0]
        if 1 <= qt_len <= len(raw_slice) - 4:
            text_bytes = raw_slice[4 : 4 + qt_len]
            cleaned = sanitize_utf8_str(text_bytes.decode("utf-8", errors="ignore"))
            cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20).strip()
            return cleaned[:120] if cleaned else None
    return None


def inspect_webp_container(data: bytes, label: str = "media.webp") -> Dict[str, Any]:
    """Parse an RFC 9649 RIFF/WebP container with strict framing, VP8X validation, and chunk bounds."""
    errors: List[str] = []
    anomalies: List[str] = []
    chunks_seen: List[str] = []
    icc_profiles: List[Dict[str, Any]] = []
    tool_cues: List[str] = []
    vp8x_info: Dict[str, Any] | None = None
    has_exif = False
    has_xmp = False
    has_iccp = False
    has_alpha = False
    has_animation = False
    valid_container = False

    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        _append_capped(errors, "Missing RIFF....WEBP 12-byte WebP container signature", MAX_MEDIA_ERRORS)
    else:
        riff_declared = struct.unpack("<I", data[4:8])[0]
        if riff_declared < 4:
            _append_capped(errors, "Invalid WebP RIFF size smaller than 4-byte WEBP form header", MAX_MEDIA_ERRORS)
            scan_end = 12
        else:
            riff_end = 8 + riff_declared
            if riff_end > len(data):
                _append_capped(errors, "Truncated RIFF WebP container payload", MAX_MEDIA_ERRORS)
                scan_end = len(data)
            else:
                if riff_end < len(data):
                    _append_capped(errors, "Trailing bytes detected after RIFF WebP container end", MAX_MEDIA_ERRORS)
                scan_end = riff_end

        pos = 12
        chunk_count = 0
        while pos + 8 <= scan_end and chunk_count < MAX_MEDIA_CHUNKS:
            fourcc = data[pos : pos + 4].decode("latin1")
            ck_len = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            payload_start = pos + 8
            payload_end = payload_start + ck_len
            if payload_end > scan_end:
                _append_capped(errors, "Truncated WebP chunk payload exceeds container boundary", MAX_MEDIA_ERRORS)
                break
            payload = data[payload_start:payload_end]
            chunks_seen.append(fourcc)
            chunk_count += 1

            if fourcc == "VP8X":
                if vp8x_info is not None:
                    _append_capped(errors, "Duplicate VP8X chunk violates RFC 9649", MAX_MEDIA_ERRORS)
                elif chunk_count != 1:
                    _append_capped(errors, "VP8X chunk must be the first chunk in an extended WebP", MAX_MEDIA_ERRORS)
                if len(payload) != 10:
                    _append_capped(errors, "Malformed VP8X chunk length (RFC 9649 requires exactly 10 bytes)", MAX_MEDIA_ERRORS)
                elif vp8x_info is None:
                    flags = payload[0]
                    if (flags & 0xC1) != 0 or payload[1:4] != b"\x00\x00\x00":
                        _append_capped(anomalies, "vp8x_nonzero_reserved_bits", 32)
                    width_m1 = payload[4] | (payload[5] << 8) | (payload[6] << 16)
                    height_m1 = payload[7] | (payload[8] << 8) | (payload[9] << 16)
                    vp8x_info = {
                        "has_icc_flag": bool(flags & 0x20),
                        "has_alpha_flag": bool(flags & 0x10),
                        "has_exif_flag": bool(flags & 0x08),
                        "has_xmp_flag": bool(flags & 0x04),
                        "has_animation_flag": bool(flags & 0x02),
                        "canvas_width": width_m1 + 1,
                        "canvas_height": height_m1 + 1,
                    }
            elif fourcc == "ICCP":
                has_iccp = True
                if len(icc_profiles) < MAX_ICC_PROFILES:
                    icc_info = _parse_icc_profile_bytes(payload[:65536], source_offset=payload_start)
                    icc_info["source_chunk"] = "WebP_ICCP"
                    icc_profiles.append(icc_info)
            elif fourcc == "ALPH":
                has_alpha = True
            elif fourcc == "EXIF":
                has_exif = True
                if len(tool_cues) < MAX_TOOL_CUES:
                    tool_cues.extend(_extract_tool_cues(payload, cap=MAX_TOOL_CUES - len(tool_cues)))
            elif fourcc == "XMP ":
                has_xmp = True
                if len(tool_cues) < MAX_TOOL_CUES:
                    tool_cues.extend(_extract_tool_cues(payload, cap=MAX_TOOL_CUES - len(tool_cues)))
            elif fourcc in ("ANIM", "ANMF"):
                has_animation = True

            pad_needed = ck_len & 1
            padded_end = payload_end + pad_needed
            if padded_end > scan_end:
                _append_capped(errors, "WebP chunk missing even-byte alignment pad", MAX_MEDIA_ERRORS)
                break
            if pad_needed and data[payload_end] != 0:
                _append_capped(anomalies, "webp_nonzero_alignment_pad_byte", 32)
            pos = padded_end

        if chunk_count >= MAX_MEDIA_CHUNKS and pos < scan_end:
            _append_capped(errors, f"WebP chunk count exceeded safety limit ({MAX_MEDIA_CHUNKS})", MAX_MEDIA_ERRORS)
        elif pos != scan_end and not errors:
            _append_capped(errors, "Unparsed trailing bytes inside WebP RIFF body", MAX_MEDIA_ERRORS)

        has_bitstream = any(c in ("VP8 ", "VP8L", "ANMF") for c in chunks_seen)
        if not has_bitstream:
            _append_capped(errors, "WebP container lacks VP8/VP8L/ANMF image bitstream chunk", MAX_MEDIA_ERRORS)

        # Cross-check VP8X declared flags against observed extended chunks
        if vp8x_info is not None:
            if vp8x_info["has_icc_flag"] != has_iccp:
                _append_capped(anomalies, "vp8x_iccp_flag_chunk_mismatch", 32)
            if vp8x_info["has_alpha_flag"] != has_alpha:
                _append_capped(anomalies, "vp8x_alpha_flag_chunk_mismatch", 32)
            if vp8x_info["has_exif_flag"] != has_exif:
                _append_capped(anomalies, "vp8x_exif_flag_chunk_mismatch", 32)
            if vp8x_info["has_xmp_flag"] != has_xmp:
                _append_capped(anomalies, "vp8x_xmp_flag_chunk_mismatch", 32)
            if vp8x_info["has_animation_flag"] != has_animation:
                _append_capped(anomalies, "vp8x_animation_flag_chunk_mismatch", 32)
        elif has_iccp or has_exif or has_xmp or has_alpha or has_animation:
            _append_capped(anomalies, "extended_chunks_present_without_vp8x", 32)

        valid_container = len(errors) == 0

    dedup_cues = list(dict.fromkeys(tool_cues))[:MAX_TOOL_CUES]
    return {
        "schema_version": "starshield-media-container/v1",
        "tool_version": f"starshield-forensics/{__version__}",
        "artifact": label,
        "format": "WEBP",
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "epistemic_tier": "OBSERVED",
        "valid_container": valid_container,
        "chunk_sequence": chunks_seen[:64],
        "chunk_count": len(chunks_seen),
        "vp8x_header": vp8x_info,
        "has_iccp": has_iccp,
        "has_exif": has_exif,
        "has_xmp": has_xmp,
        "has_animation": has_animation,
        "icc_profiles": icc_profiles,
        "software_tool_cues": dedup_cues,
        "structural_anomalies": anomalies,
        "structural_errors": errors[:MAX_MEDIA_ERRORS],
        "alternative_explanations": list(MEDIA_ALTERNATIVE_EXPLANATIONS),
    }


def _looks_like_qt_unversioned_meta(data: bytes, payload_start: int, payload_end: int) -> bool:
    """Detect classic QuickTime `meta` box lacking the 4-byte ISO BMFF FullBox version/flags prefix."""
    if payload_end - payload_start < 8:
        return False
    sz, btype = struct.unpack(">I4s", data[payload_start : payload_start + 8])
    return btype in _QT_META_CHILDREN and sz >= 8 and (payload_start + sz) <= payload_end


def inspect_mp4_mov_container(data: bytes, label: str = "media.mp4") -> Dict[str, Any]:
    """Parse an ISO BMFF MP4 / QuickTime MOV box tree with strict depth, count, and loop bounds."""
    errors: List[str] = []
    top_level_boxes: List[str] = []
    has_moov = False
    ftyp_info: Dict[str, Any] | None = None
    mvhd_info: Dict[str, Any] | None = None
    track_timestamps: List[Dict[str, Any]] = []
    handlers: List[str] = []
    encoder_tags: List[str] = []
    tool_cues: List[str] = []
    xmp_uuid_count = 0
    box_budget = [MAX_BOX_COUNT]
    anomalies: List[str] = []

    def _walk_boxes(start: int, end: int, depth: int) -> None:
        nonlocal has_moov, ftyp_info, mvhd_info, xmp_uuid_count
        if depth > MAX_BOX_DEPTH:
            _append_capped(errors, f"ISO BMFF box nesting exceeded depth limit ({MAX_BOX_DEPTH})", MAX_MEDIA_ERRORS)
            return
        pos = start
        while pos + 8 <= end:
            if box_budget[0] <= 0:
                _append_capped(errors, f"ISO BMFF box count exceeded safety cap ({MAX_BOX_COUNT})", MAX_MEDIA_ERRORS)
                return
            box_budget[0] -= 1

            size32, btype_raw = struct.unpack(">I4s", data[pos : pos + 8])
            hdr_len = 8
            if size32 == 1:
                if pos + 16 > end:
                    _append_capped(errors, "Truncated 64-bit largesize box header", MAX_MEDIA_ERRORS)
                    return
                box_size = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
                hdr_len = 16
            elif size32 == 0:
                box_size = end - pos
            else:
                box_size = size32

            if box_size < hdr_len:
                _append_capped(errors, "Invalid ISO BMFF box size smaller than header length", MAX_MEDIA_ERRORS)
                return
            box_end = pos + box_size
            if box_end > end:
                _append_capped(errors, "Truncated ISO BMFF box declares size beyond container boundary", MAX_MEDIA_ERRORS)
                return

            btype = btype_raw.decode("latin1")
            if depth == 0:
                if btype == "moov":
                    has_moov = True
                if len(top_level_boxes) < 64:
                    top_level_boxes.append(btype)

            payload_start = pos + hdr_len
            payload_end = box_end
            payload_len = payload_end - payload_start

            if btype == "ftyp" and ftyp_info is None:
                if payload_len < 8:
                    _append_capped(errors, "Truncated ISO BMFF ftyp box payload", MAX_MEDIA_ERRORS)
                else:
                    major = data[payload_start : payload_start + 4].decode("latin1")
                    minor = struct.unpack(">I", data[payload_start + 4 : payload_start + 8])[0]
                    compat = []
                    for cpos in range(payload_start + 8, min(payload_end, payload_start + 136), 4):
                        if cpos + 4 <= payload_end:
                            compat.append(data[cpos : cpos + 4].decode("latin1"))
                    ftyp_info = {"major_brand": major, "minor_version": minor, "compatible_brands": compat}

            elif btype == "mvhd" and mvhd_info is None:
                if payload_len < 4:
                    _append_capped(errors, "Truncated ISO BMFF mvhd header", MAX_MEDIA_ERRORS)
                else:
                    ver = data[payload_start]
                    if ver == 0:
                        if payload_len < 20:
                            _append_capped(errors, "Truncated mvhd v0 payload", MAX_MEDIA_ERRORS)
                        else:
                            c_time, m_time, timescale, duration = struct.unpack(
                                ">IIII", data[payload_start + 4 : payload_start + 20]
                            )
                            mvhd_info = {
                                "version": 0,
                                "creation_time_raw": c_time,
                                "modification_time_raw": m_time,
                                "creation_time_utc": _mac_seconds_to_utc(c_time),
                                "modification_time_utc": _mac_seconds_to_utc(m_time),
                                "timescale": timescale,
                                "duration_sec": round(duration / timescale, 3) if timescale > 0 else None,
                            }
                    elif ver == 1:
                        if payload_len < 32:
                            _append_capped(errors, "Truncated mvhd v1 payload", MAX_MEDIA_ERRORS)
                        else:
                            c_time, m_time, timescale, duration = struct.unpack(
                                ">QQIQ", data[payload_start + 4 : payload_start + 32]
                            )
                            mvhd_info = {
                                "version": 1,
                                "creation_time_raw": c_time,
                                "modification_time_raw": m_time,
                                "creation_time_utc": _mac_seconds_to_utc(c_time),
                                "modification_time_utc": _mac_seconds_to_utc(m_time),
                                "timescale": timescale,
                                "duration_sec": round(duration / timescale, 3) if timescale > 0 else None,
                            }
                    else:
                        _append_capped(errors, "Unsupported mvhd box version (expected 0 or 1)", MAX_MEDIA_ERRORS)

                    if mvhd_info is not None:
                        c_t = int(mvhd_info["creation_time_raw"])
                        m_t = int(mvhd_info["modification_time_raw"])
                        if c_t == 0 and m_t == 0:
                            _append_capped(anomalies, "mvhd_epoch_zero_timestamps", 32)
                        elif c_t > 0 and m_t > 0 and m_t < c_t:
                            _append_capped(anomalies, "mvhd_modification_before_creation", 32)

            elif btype == "tkhd" and len(track_timestamps) < 16:
                if payload_len < 4:
                    _append_capped(errors, "Truncated ISO BMFF tkhd header", MAX_MEDIA_ERRORS)
                else:
                    ver = data[payload_start]
                    if ver == 0 and payload_len >= 20:
                        c_time, m_time, track_id = struct.unpack(">III", data[payload_start + 4 : payload_start + 16])
                        track_timestamps.append(
                            {
                                "track_id": track_id,
                                "creation_time_utc": _mac_seconds_to_utc(c_time),
                                "modification_time_utc": _mac_seconds_to_utc(m_time),
                            }
                        )
                    elif ver == 1 and payload_len >= 28:
                        c_time, m_time, track_id = struct.unpack(">QQI", data[payload_start + 4 : payload_start + 24])
                        track_timestamps.append(
                            {
                                "track_id": track_id,
                                "creation_time_utc": _mac_seconds_to_utc(c_time),
                                "modification_time_utc": _mac_seconds_to_utc(m_time),
                            }
                        )
                    else:
                        _append_capped(errors, "Unsupported or truncated tkhd box payload", MAX_MEDIA_ERRORS)

            elif btype == "hdlr" and payload_len >= 24 and len(handlers) < 16:
                htype = data[payload_start + 8 : payload_start + 12].decode("latin1")
                hname_raw = data[payload_start + 24 : min(payload_end, payload_start + 128)]
                hname = _decode_qt_or_c_string(hname_raw)
                handlers.append(f"{htype}:{hname}" if hname else htype)
                if len(tool_cues) < MAX_TOOL_CUES:
                    tool_cues.extend(_extract_tool_cues(hname_raw, cap=MAX_TOOL_CUES - len(tool_cues)))

            elif btype == "uuid" and payload_len >= 16:
                u = data[payload_start : payload_start + 16]
                if u == _ADOBE_XMP_UUID:
                    xmp_uuid_count += 1
                    xmp_slice = data[payload_start + 16 : min(payload_end, payload_start + 16 + 65536)]
                    if len(tool_cues) < MAX_TOOL_CUES:
                        tool_cues.extend(_extract_tool_cues(xmp_slice, cap=MAX_TOOL_CUES - len(tool_cues)))

            elif btype in ("\xa9too", "\xa9swr"):
                raw_slice = data[payload_start : min(payload_end, payload_start + 512)]
                extracted = _extract_ilst_utf8_payload(raw_slice)
                if extracted and len(encoder_tags) < MAX_ENCODER_TAGS:
                    encoder_tags.append(extracted)
                if len(tool_cues) < MAX_TOOL_CUES:
                    tool_cues.extend(_extract_tool_cues(raw_slice, cap=MAX_TOOL_CUES - len(tool_cues)))

            elif btype == "data" and payload_len > 8:
                # Direct `data` box inside indexed QuickTime `ilst` items: only decode UTF-8 (type_indicator == 1)
                type_ind = struct.unpack(">I", data[payload_start : payload_start + 4])[0]
                if type_ind == 1:
                    val_slice = data[payload_start + 8 : min(payload_end, payload_start + 520)]
                    cleaned = sanitize_utf8_str(val_slice.decode("utf-8", errors="ignore"))
                    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20).strip()
                    if cleaned and len(encoder_tags) < MAX_ENCODER_TAGS:
                        encoder_tags.append(cleaned[:120])
                    if len(tool_cues) < MAX_TOOL_CUES:
                        tool_cues.extend(_extract_tool_cues(val_slice, cap=MAX_TOOL_CUES - len(tool_cues)))

            if btype in _ISO_CONTAINER_BOXES:
                _walk_boxes(payload_start, payload_end, depth + 1)
            elif btype in _ISO_FULLBOX_CONTAINERS:
                if _looks_like_qt_unversioned_meta(data, payload_start, payload_end):
                    _walk_boxes(payload_start, payload_end, depth + 1)
                elif payload_len >= 4 and data[payload_start] in (0, 1) and data[payload_start + 1 : payload_start + 4] == b"\x00\x00\x00":
                    if payload_len > 4:
                        _walk_boxes(payload_start + 4, payload_end, depth + 1)
                elif payload_len > 0:
                    _append_capped(errors, "Malformed ISO BMFF meta box header", MAX_MEDIA_ERRORS)
            elif depth > 0 and btype_raw[:2] == b"\x00\x00" and payload_len >= 16 and data[payload_start + 4 : payload_start + 8] == b"data":
                # QuickTime indexed `ilst` child box (e.g. `\x00\x00\x00\x01` wrapping `data`)
                _walk_boxes(payload_start, payload_end, depth + 1)

            pos = box_end

        if pos != end and not errors:
            _append_capped(errors, "Unparsed trailing bytes in ISO BMFF container", MAX_MEDIA_ERRORS)

    if len(data) < 12:
        _append_capped(errors, "File shorter than 12-byte ISO BMFF minimum", MAX_MEDIA_ERRORS)
    else:
        _walk_boxes(0, len(data), 0)
        if ftyp_info is None and not has_moov:
            _append_capped(errors, "Missing ISO BMFF 'ftyp' and 'moov' top-level boxes", MAX_MEDIA_ERRORS)

    fmt = "MOV" if (ftyp_info and ftyp_info["major_brand"] == "qt  ") else "MP4"
    valid_container = len(errors) == 0 and (ftyp_info is not None or has_moov)
    return {
        "schema_version": "starshield-media-container/v1",
        "tool_version": f"starshield-forensics/{__version__}",
        "artifact": label,
        "format": fmt,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "epistemic_tier": "OBSERVED",
        "valid_container": valid_container,
        "top_level_boxes": top_level_boxes,
        "ftyp": ftyp_info,
        "mvhd": mvhd_info,
        "track_timestamps": track_timestamps,
        "handlers": handlers,
        "encoder_tags": list(dict.fromkeys(encoder_tags))[:MAX_ENCODER_TAGS],
        "xmp_uuid_boxes": xmp_uuid_count,
        "software_tool_cues": list(dict.fromkeys(tool_cues))[:MAX_TOOL_CUES],
        "structural_anomalies": anomalies,
        "structural_errors": errors[:MAX_MEDIA_ERRORS],
        "alternative_explanations": list(MEDIA_ALTERNATIVE_EXPLANATIONS),
    }


def _looks_like_iso_bmff_header(data: bytes) -> bool:
    if len(data) < 12 or data[4:8] not in _ISO_TOP_LEVEL_MAGIC:
        return False
    size32 = struct.unpack(">I", data[:4])[0]
    if size32 == 0:
        return True
    if size32 == 1:
        return len(data) >= 16
    return size32 >= 8


def inspect_media_container(data: bytes, label: str = "media") -> Dict[str, Any]:
    """Auto-detect and inspect RIFF/WebP or ISO BMFF MP4/MOV containers strictly in Python stdlib."""
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return inspect_webp_container(data, label=label)
    if _looks_like_iso_bmff_header(data):
        return inspect_mp4_mov_container(data, label=label)
    return {
        "schema_version": "starshield-media-container/v1",
        "tool_version": f"starshield-forensics/{__version__}",
        "artifact": label,
        "format": "UNKNOWN",
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "epistemic_tier": "OBSERVED",
        "valid_container": False,
        "structural_errors": ["Input does not match RIFF/WebP or ISO BMFF MP4/MOV container magic"],
        "alternative_explanations": list(MEDIA_ALTERNATIVE_EXPLANATIONS),
    }


def apply_media_redaction(
    report: Dict[str, Any],
    *,
    redact: bool = True,
    salt: bytes | None = None,
) -> Dict[str, Any]:
    """Return a deep-copied media report masking paths, hashes, sizes, timestamps, tool cues, and custom FourCCs."""
    out = copy.deepcopy(report)
    if not redact:
        return out
    use_salt = DEFAULT_EPHEMERAL_SALT if salt is None else salt

    def _mask_val(val: str) -> str:
        mac = hmac.new(use_salt, val.encode("utf-8", errors="replace"), get_active_hmac_callable()).hexdigest()[:12]
        return f"[REDACTED_HMAC:{mac}]"

    out["artifact"] = "[REDACTED_MEDIA_LABEL]"
    out["sha256"] = "[OMITTED_IN_MASKED_MODE]"
    out["size_bytes"] = None

    if isinstance(out.get("chunk_sequence"), list):
        out["chunk_sequence"] = [
            c if c in _STANDARD_WEBP_FOURCCS else "[REDACTED_FOURCC]" for c in out["chunk_sequence"]
        ]
    if isinstance(out.get("top_level_boxes"), list):
        out["top_level_boxes"] = [
            b if b in _STANDARD_ISO_BOXES else "[REDACTED_FOURCC]" for b in out["top_level_boxes"]
        ]
    if isinstance(out.get("ftyp"), dict):
        ft = out["ftyp"]
        if ft.get("major_brand") not in _STANDARD_ISO_BRANDS:
            ft["major_brand"] = "[REDACTED_BRAND]"
        if isinstance(ft.get("compatible_brands"), list):
            ft["compatible_brands"] = [
                b if b in _STANDARD_ISO_BRANDS else "[REDACTED_BRAND]" for b in ft["compatible_brands"]
            ]

    if isinstance(out.get("mvhd"), dict):
        mv = out["mvhd"]
        for k in ("creation_time_utc", "modification_time_utc"):
            if mv.get(k) is not None:
                mv[k] = "[REDACTED_MEDIA_TIMESTAMP]"
        mv["creation_time_raw"] = None
        mv["modification_time_raw"] = None

    for trk in out.get("track_timestamps", []):
        if isinstance(trk, dict):
            for k in ("creation_time_utc", "modification_time_utc"):
                if trk.get(k) is not None:
                    trk[k] = "[REDACTED_MEDIA_TIMESTAMP]"

    if isinstance(out.get("encoder_tags"), list):
        out["encoder_tags"] = [_mask_val(str(t)) for t in out["encoder_tags"]]
    if isinstance(out.get("software_tool_cues"), list):
        out["software_tool_cues"] = [_mask_val(str(t)) for t in out["software_tool_cues"]]
    if isinstance(out.get("handlers"), list):
        red_h = []
        for h in out["handlers"]:
            ht = str(h).split(":", 1)[0]
            ht_safe = ht if ht in _STANDARD_HANDLER_TYPES else "[REDACTED_FOURCC]"
            red_h.append(f"{ht_safe}:[REDACTED]" if ":" in str(h) else ht_safe)
        out["handlers"] = red_h

    for prof in out.get("icc_profiles", []):
        if isinstance(prof, dict):
            if "source_offset" in prof:
                prof["source_offset"] = None
            for mk in ("description_hint", "profile_creator", "preferred_cmm", "primary_platform"):
                if prof.get(mk) is not None and str(prof[mk]):
                    prof[mk] = _mask_val(str(prof[mk]))
            if prof.get("valid_icc_header") is False and prof.get("reason"):
                prof["reason"] = "Invalid or malformed ISO 15076-1 ICC profile header"
    return out


# ---------------------------------------------------------------------------
# Clean-Room Synthetic Fixture Builders (Tests, Demo & Fuzz Seeds)
# ---------------------------------------------------------------------------


def build_valid_webp_with_xmp_and_iccp(
    tool_name: str = "Adobe Photoshop 25.0",
    icc_desc: str = "Display P3",
) -> bytes:
    """Build a minimal structurally valid RFC 9649 WebP container with VP8X, ICCP, VP8L, and XMP."""
    vp8x_body = bytes([0x24, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    desc_bytes = icc_desc.encode("ascii")
    icc_hdr = bytearray(128)
    icc_hdr[0:4] = struct.pack(">I", 128 + len(desc_bytes))
    icc_hdr[4:8] = b"APPL"
    icc_hdr[16:20] = b"RGB "
    icc_hdr[20:24] = b"XYZ "
    icc_hdr[36:40] = b"acsp"
    icc_hdr[40:44] = b"APPL"
    icc_body = bytes(icc_hdr) + desc_bytes
    vp8l_body = b"\x2f\x00\x00\x00\x00"
    xmp_body = f"<x:xmpmeta><rdf:Description xmp:CreatorTool='{tool_name}'/></x:xmpmeta>".encode("utf-8")

    def _ck(fourcc: bytes, body: bytes) -> bytes:
        pad = b"\x00" if (len(body) & 1) else b""
        return fourcc + struct.pack("<I", len(body)) + body + pad

    inner = b"WEBP" + _ck(b"VP8X", vp8x_body) + _ck(b"ICCP", icc_body) + _ck(b"VP8L", vp8l_body) + _ck(b"XMP ", xmp_body)
    return b"RIFF" + struct.pack("<I", len(inner)) + inner


def build_valid_mp4_with_mvhd_and_xmp(
    encoder_tool: str = "Lavf60.16.100",
    creation_utc: str = "2026-01-15T10:00:00Z",
    modification_utc: str = "2026-01-15T10:05:00Z",
) -> bytes:
    """Build a minimal structurally valid ISO BMFF MP4 container with ftyp, moov/mvhd/udta/meta/ilst, and XMP uuid."""

    def _box(btype: bytes, payload: bytes) -> bytes:
        return struct.pack(">I4s", 8 + len(payload), btype) + payload

    c_dt = datetime.fromisoformat(creation_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    m_dt = datetime.fromisoformat(modification_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    c_mac = int((c_dt - _MAC_EPOCH_UTC).total_seconds())
    m_mac = int((m_dt - _MAC_EPOCH_UTC).total_seconds())

    ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2mp41")
    mvhd_body = struct.pack(">B3sIIII", 0, b"\x00\x00\x00", c_mac, m_mac, 1000, 5000) + (b"\x00" * 80)
    mvhd = _box(b"mvhd", mvhd_body)

    data_atom = _box(b"data", struct.pack(">II", 1, 0) + encoder_tool.encode("utf-8"))
    too_atom = _box(b"\xa9too", data_atom)
    ilst = _box(b"ilst", too_atom)
    meta = _box(b"meta", b"\x00\x00\x00\x00" + ilst)
    udta = _box(b"udta", meta)
    moov = _box(b"moov", mvhd + udta)

    xmp_xml = f"<x:xmpmeta><rdf:Description xmp:CreatorTool='{encoder_tool}'/></x:xmpmeta>".encode("utf-8")
    uuid_box = _box(b"uuid", _ADOBE_XMP_UUID + xmp_xml)
    return ftyp + moov + uuid_box
