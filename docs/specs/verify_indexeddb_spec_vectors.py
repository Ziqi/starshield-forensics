#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""Self-contained reference test-vector generator, subset decoder, and
bit-exactness verifier for the Chromium IndexedDB Binary Forensic Format
Specification (v1.0).

Pure Python >= 3.10 standard library implementation (zero external packages).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import struct
import sys
from typing import Any

# ---------------------------------------------------------------------------
# §1 & §2: Primitive Encodings, KeyPrefix Bit-Packing & idb_cmp1 Comparator
# ---------------------------------------------------------------------------

MAX_SIGNED_INT64 = 0x7FFFFFFFFFFFFFFF
MAX_SNAPPY_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_RECURSION_DEPTH = 64

# Chromium DatabaseMetaDataKey blob number constants (indexed_db_leveldb_coding.cc)
K_ALL_BLOBS_NUMBER = 1
K_BLOB_GENERATOR_INITIAL_NUMBER = 2


def encode_byte(val: int) -> bytes:
    if not (0 <= val <= 0xFF):
        raise ValueError(f"Byte out of range: {val}")
    return bytes([val])


def encode_bool(val: bool) -> bytes:
    return b"\x01" if val else b"\x00"


def decode_bool(buf: bytes, pos: int = 0) -> tuple[bool, int]:
    if pos >= len(buf):
        raise ValueError("Truncated Bool")
    return (buf[pos] != 0), pos + 1


def encode_int(val: int) -> bytes:
    """Chromium EncodeInt: non-negative int64 stripped little-endian (>=1 byte)."""
    if val < 0 or val > MAX_SIGNED_INT64:
        raise ValueError(f"EncodeInt requires non-negative int64, got {val}")
    out = bytearray()
    n = val
    while True:
        out.append(n & 0xFF)
        n >>= 8
        if n == 0:
            break
    return bytes(out)


def encode_int_fixed_width(val: int, width: int) -> bytes:
    raw = encode_int(val)
    if len(raw) > width:
        raise ValueError(f"Value {val} exceeds width {width}")
    return raw + b"\x00" * (width - len(raw))


def decode_int(slice_bytes: bytes) -> int:
    """Chromium DecodeInt: consumes entire slice as stripped little-endian int64."""
    if not slice_bytes or len(slice_bytes) > 8:
        raise ValueError(f"Invalid EncodeInt slice length: {len(slice_bytes)}")
    acc = 0
    for idx, byte_val in enumerate(slice_bytes):
        acc |= byte_val << (8 * idx)
    if acc > MAX_SIGNED_INT64:
        raise ValueError("Decoded integer overflows signed int64")
    return acc


def encode_data_format_version(v8_version: int, blink_version: int) -> bytes:
    """Chromium IndexedDBDataFormatVersion::Encode():
    packed = (int64(v8_version) << 32) | uint32(blink_version), via EncodeInt."""
    if not (0 <= v8_version <= 0x7FFFFFFF and 0 <= blink_version <= 0xFFFFFFFF):
        raise ValueError("Invalid V8 or Blink data format version component")
    packed = (v8_version << 32) | blink_version
    return encode_int(packed)


def decode_data_format_version(slice_bytes: bytes) -> tuple[int, int]:
    packed = decode_int(slice_bytes)
    return (packed >> 32), (packed & 0xFFFFFFFF)


def encode_varint(val: int) -> bytes:
    """Chromium EncodeVarInt: unsigned base-128 LEB128 over non-negative int64
    (DCHECK_GE(from, 0), 1..9 bytes on wire)."""
    if val < 0 or val > MAX_SIGNED_INT64:
        raise ValueError(f"EncodeVarInt requires non-negative int64, got {val}")
    out = bytearray()
    n = val
    while True:
        low = n & 0x7F
        n >>= 7
        if n:
            out.append(low | 0x80)
        else:
            out.append(low)
            break
    return bytes(out)


def decode_varint(buf: bytes, pos: int = 0) -> tuple[int, int]:
    """Decodes unsigned LEB128 up to 10-byte ceiling within non-negative int64."""
    acc = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated VarInt")
        if shift > 63:
            raise ValueError("VarInt shift overflow")
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 0x00:
            raise ValueError("VarInt overflows non-negative signed int64")
        acc |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if acc > MAX_SIGNED_INT64:
                raise ValueError("VarInt exceeds non-negative signed int64")
            return acc, pos
        shift += 7


def encode_zigzag32(val: int) -> bytes:
    if not (-0x80000000 <= val <= 0x7FFFFFFF):
        raise ValueError(f"int32 out of range: {val}")
    zz = ((val << 1) ^ (val >> 31)) & 0xFFFFFFFF
    return encode_varint(zz)


def decode_zigzag32(buf: bytes, pos: int = 0) -> tuple[int, int]:
    zz, pos = decode_varint(buf, pos)
    if zz > 0xFFFFFFFF:
        raise ValueError(f"ZigZag32 VarInt exceeds 32-bit unsigned range: {zz}")
    val = (zz >> 1) ^ -(zz & 1)
    return val, pos


def encode_utf16be(text: str) -> bytes:
    """Encodes WTF-16 / UTF-16 code units in big-endian order, preserving lone
    surrogates (0xD800..0xDFFF) losslessly via surrogatepass."""
    return text.encode("utf-16-be", "surrogatepass")


def decode_utf16be(raw: bytes) -> str:
    """Decodes WTF-16BE code units losslessly without replacing lone surrogates."""
    if len(raw) % 2 != 0:
        raise ValueError("Odd byte length for UTF-16BE string")
    return raw.decode("utf-16-be", "surrogatepass")


def encode_string_with_length(text: str) -> bytes:
    u16 = encode_utf16be(text)
    code_units = len(u16) // 2
    return encode_varint(code_units) + u16


def decode_string_with_length_raw(buf: bytes, pos: int = 0) -> tuple[bytes, int]:
    """Returns raw 2*N WTF-16BE bytes prior to any transcoding."""
    code_units, pos = decode_varint(buf, pos)
    byte_len = code_units * 2
    if pos + byte_len > len(buf):
        raise ValueError("Truncated StringWithLength")
    return buf[pos : pos + byte_len], pos + byte_len


def decode_string_with_length(buf: bytes, pos: int = 0) -> tuple[str, int]:
    raw_u16, next_pos = decode_string_with_length_raw(buf, pos)
    return decode_utf16be(raw_u16), next_pos


def encode_binary(payload: bytes) -> bytes:
    return encode_varint(len(payload)) + payload


def decode_binary(buf: bytes, pos: int = 0) -> tuple[bytes, int]:
    byte_len, pos = decode_varint(buf, pos)
    if pos + byte_len > len(buf):
        raise ValueError("Truncated Binary field")
    return buf[pos : pos + byte_len], pos + byte_len


def encode_double(val: float) -> bytes:
    if val == 0.0:
        val = 0.0  # Canonicalize -0.0 to +0.0 per IndexedDB key equality
    return struct.pack("<d", val)


def decode_double(buf: bytes, pos: int = 0) -> tuple[float, int]:
    if pos + 8 > len(buf):
        raise ValueError("Truncated IEEE-754 float64")
    return struct.unpack("<d", buf[pos : pos + 8])[0], pos + 8


def encode_key_prefix(database_id: int, object_store_id: int, index_id: int) -> bytes:
    db_raw = encode_int(database_id)
    os_raw = encode_int(object_store_id)
    idx_raw = encode_int(index_id)
    if not (1 <= len(db_raw) <= 8 and 1 <= len(os_raw) <= 8 and 1 <= len(idx_raw) <= 4):
        raise ValueError("KeyPrefix ID byte width out of bounds")
    header = ((len(db_raw) - 1) << 5) | ((len(os_raw) - 1) << 2) | (len(idx_raw) - 1)
    return bytes([header]) + db_raw + os_raw + idx_raw


def decode_key_prefix(buf: bytes, pos: int = 0) -> tuple[tuple[int, int, int], int]:
    if pos >= len(buf):
        raise ValueError("Empty KeyPrefix")
    header = buf[pos]
    pos += 1
    db_len = ((header >> 5) & 0x07) + 1
    os_len = ((header >> 2) & 0x07) + 1
    idx_len = (header & 0x03) + 1
    if pos + db_len + os_len + idx_len > len(buf):
        raise ValueError("Truncated KeyPrefix body")
    db_id = decode_int(buf[pos : pos + db_len])
    pos += db_len
    os_id = decode_int(buf[pos : pos + os_len])
    pos += os_len
    idx_id = decode_int(buf[pos : pos + idx_len])
    pos += idx_len
    return (db_id, os_id, idx_id), pos


def classify_key_prefix(prefix: tuple[int, int, int]) -> str:
    db_id, os_id, idx_id = prefix
    if db_id == 0 and os_id == 0 and idx_id == 0:
        return "GLOBAL_METADATA"
    if db_id > 0 and os_id == 0 and idx_id == 0:
        return "DATABASE_METADATA"
    if db_id > 0 and os_id > 0:
        if idx_id == 1:
            return "OBJECT_STORE_DATA"
        if idx_id == 2:
            return "EXISTS_ENTRY"
        if idx_id == 3:
            return "BLOB_ENTRY"
        if idx_id >= 30:
            return "INDEX_DATA"
    return "RESERVED_OR_INVALID"


# ---------------------------------------------------------------------------
# §3 & §4: Metadata Keys, IDBKeyPath, IDBKey & Record Value Envelopes
# ---------------------------------------------------------------------------

IDB_KEY_NULL = 0
IDB_KEY_STRING = 1
IDB_KEY_DATE = 2
IDB_KEY_NUMBER = 3
IDB_KEY_ARRAY = 4
IDB_KEY_MIN_KEY = 5
IDB_KEY_BINARY = 6

_IDB_TYPE_ORDER_RANK = {
    IDB_KEY_MIN_KEY: -1,
    IDB_KEY_NUMBER: 0,
    IDB_KEY_DATE: 1,
    IDB_KEY_STRING: 2,
    IDB_KEY_BINARY: 3,
    IDB_KEY_ARRAY: 4,
    IDB_KEY_NULL: 5,
}


def _cmp(a: Any, b: Any) -> int:
    return -1 if a < b else (1 if a > b else 0)


def encode_idb_key(key_type: int, value: Any = None, depth: int = 0) -> bytes:
    if depth > MAX_RECURSION_DEPTH:
        raise ValueError(
            f"IDBKey nesting exceeds MAX_RECURSION_DEPTH ({MAX_RECURSION_DEPTH})"
        )
    if key_type in (IDB_KEY_NULL, IDB_KEY_MIN_KEY):
        return bytes([key_type])
    if key_type == IDB_KEY_NUMBER:
        return bytes([IDB_KEY_NUMBER]) + encode_double(float(value))
    if key_type == IDB_KEY_DATE:
        return bytes([IDB_KEY_DATE]) + encode_double(float(value))
    if key_type == IDB_KEY_STRING:
        return bytes([IDB_KEY_STRING]) + encode_string_with_length(str(value))
    if key_type == IDB_KEY_BINARY:
        return bytes([IDB_KEY_BINARY]) + encode_binary(bytes(value))
    if key_type == IDB_KEY_ARRAY:
        items = list(value)
        body = b"".join(encode_idb_key(t, v, depth + 1) for (t, v) in items)
        return bytes([IDB_KEY_ARRAY]) + encode_varint(len(items)) + body
    raise ValueError(f"Unsupported IDBKey tag: {key_type}")


def decode_idb_key(
    buf: bytes, pos: int = 0, depth: int = 0
) -> tuple[tuple[int, Any], int]:
    if depth > MAX_RECURSION_DEPTH:
        raise ValueError(f"IDBKey recursion depth exceeds {MAX_RECURSION_DEPTH}")
    if pos >= len(buf):
        raise ValueError("Truncated IDBKey tag")
    tag = buf[pos]
    pos += 1
    if tag in (IDB_KEY_NULL, IDB_KEY_MIN_KEY):
        return (tag, None), pos
    if tag in (IDB_KEY_NUMBER, IDB_KEY_DATE):
        num, pos = decode_double(buf, pos)
        return (tag, num), pos
    if tag == IDB_KEY_STRING:
        s, pos = decode_string_with_length(buf, pos)
        return (tag, s), pos
    if tag == IDB_KEY_BINARY:
        b, pos = decode_binary(buf, pos)
        return (tag, b), pos
    if tag == IDB_KEY_ARRAY:
        count, pos = decode_varint(buf, pos)
        arr = []
        for _ in range(count):
            elem, pos = decode_idb_key(buf, pos, depth + 1)
            arr.append(elem)
        return (tag, arr), pos
    raise ValueError(f"Unknown IDBKey tag: 0x{tag:02x}")


def compare_decoded_idb_keys(a: tuple[int, Any], b: tuple[int, Any]) -> int:
    """Compares decoded IDBKeys per W3C / Chromium idb_cmp1 rules. String keys
    are compared directly as raw WTF-16BE unsigned 16-bit code-unit bytes."""
    ta, va = a
    tb, vb = b
    ra = _IDB_TYPE_ORDER_RANK[ta]
    rb = _IDB_TYPE_ORDER_RANK[tb]
    if ra != rb:
        return _cmp(ra, rb)
    if ta in (IDB_KEY_NULL, IDB_KEY_MIN_KEY):
        return 0
    if ta in (IDB_KEY_NUMBER, IDB_KEY_DATE, IDB_KEY_BINARY):
        return _cmp(va, vb)
    if ta == IDB_KEY_STRING:
        raw_a = va if isinstance(va, bytes) else encode_utf16be(va)
        raw_b = vb if isinstance(vb, bytes) else encode_utf16be(vb)
        return _cmp(raw_a, raw_b)
    if ta == IDB_KEY_ARRAY:
        for ea, eb in zip(va, vb, strict=False):
            c = compare_decoded_idb_keys(ea, eb)
            if c != 0:
                return c
        return _cmp(len(va), len(vb))
    raise ValueError(f"Unhandled IDBKey type {ta}")


def _compare_global_metadata_suffix(
    key_a: bytes, pos_a: int, key_b: bytes, pos_b: int
) -> int:
    type_a, type_b = key_a[pos_a], key_b[pos_b]
    if type_a != type_b:
        return _cmp(type_a, type_b)
    pos_a += 1
    pos_b += 1
    if type_a < 7:
        return 0
    if type_a == 0x64:  # Retired Database ID (VarInt)
        db_a, _ = decode_varint(key_a, pos_a)
        db_b, _ = decode_varint(key_b, pos_b)
        return _cmp(db_a, db_b)
    if type_a == 0xC9:  # DatabaseNameKey (origin, db_name raw WTF-16BE)
        org_a, pos_a = decode_string_with_length_raw(key_a, pos_a)
        org_b, pos_b = decode_string_with_length_raw(key_b, pos_b)
        c = _cmp(org_a, org_b)
        if c != 0:
            return c
        dbn_a, _ = decode_string_with_length_raw(key_a, pos_a)
        dbn_b, _ = decode_string_with_length_raw(key_b, pos_b)
        return _cmp(dbn_a, dbn_b)
    return _cmp(key_a[pos_a:], key_b[pos_b:])


def _compare_database_metadata_suffix(
    key_a: bytes, pos_a: int, key_b: bytes, pos_b: int
) -> int:
    type_a, type_b = key_a[pos_a], key_b[pos_b]
    if type_a != type_b:
        return _cmp(type_a, type_b)
    pos_a += 1
    pos_b += 1
    if type_a < 6:
        return 0
    if type_a == 0x32:  # ObjectStoreMetaDataKey (os_id: VarInt, meta_type: Byte)
        os_a, pos_a = decode_varint(key_a, pos_a)
        os_b, pos_b = decode_varint(key_b, pos_b)
        if os_a != os_b:
            return _cmp(os_a, os_b)
        return _cmp(key_a[pos_a], key_b[pos_b])
    if (
        type_a == 0x64
    ):  # IndexMetaDataKey (os_id: VarInt, idx_id: VarInt, meta_type: Byte)
        os_a, pos_a = decode_varint(key_a, pos_a)
        os_b, pos_b = decode_varint(key_b, pos_b)
        if os_a != os_b:
            return _cmp(os_a, os_b)
        idx_a, pos_a = decode_varint(key_a, pos_a)
        idx_b, pos_b = decode_varint(key_b, pos_b)
        if idx_a != idx_b:
            return _cmp(idx_a, idx_b)
        return _cmp(key_a[pos_a], key_b[pos_b])
    if type_a == 0x96:
        os_a, _ = decode_varint(key_a, pos_a)
        os_b, _ = decode_varint(key_b, pos_b)
        return _cmp(os_a, os_b)
    if type_a == 0x97:
        os_a, pos_a = decode_varint(key_a, pos_a)
        os_b, pos_b = decode_varint(key_b, pos_b)
        if os_a != os_b:
            return _cmp(os_a, os_b)
        idx_a, _ = decode_varint(key_a, pos_a)
        idx_b, _ = decode_varint(key_b, pos_b)
        return _cmp(idx_a, idx_b)
    if type_a == 0xC8:
        sn_a, _ = decode_string_with_length_raw(key_a, pos_a)
        sn_b, _ = decode_string_with_length_raw(key_b, pos_b)
        return _cmp(sn_a, sn_b)
    if type_a == 0xC9:
        os_a, pos_a = decode_varint(key_a, pos_a)
        os_b, pos_b = decode_varint(key_b, pos_b)
        if os_a != os_b:
            return _cmp(os_a, os_b)
        in_a, _ = decode_string_with_length_raw(key_a, pos_a)
        in_b, _ = decode_string_with_length_raw(key_b, pos_b)
        return _cmp(in_a, in_b)
    return _cmp(key_a[pos_a:], key_b[pos_b:])


def idb_cmp1_user_keys(key_a: bytes, key_b: bytes) -> int:
    """Clean-room reference implementation of Chromium's idb_cmp1 comparator,
    including asymmetric prefix-only IndexDataKey bounds and CompareSuffix
    (index_key -> primary_key -> sequence_number) ordering."""
    pref_a, pos_a = decode_key_prefix(key_a, 0)
    pref_b, pos_b = decode_key_prefix(key_b, 0)
    if pref_a != pref_b:
        return _cmp(pref_a, pref_b)
    if pos_a >= len(key_a) or pos_b >= len(key_b):
        return _cmp(len(key_a) - pos_a, len(key_b) - pos_b)
    kind = classify_key_prefix(pref_a)
    if kind == "GLOBAL_METADATA":
        return _compare_global_metadata_suffix(key_a, pos_a, key_b, pos_b)
    if kind == "DATABASE_METADATA":
        return _compare_database_metadata_suffix(key_a, pos_a, key_b, pos_b)
    if kind in ("OBJECT_STORE_DATA", "EXISTS_ENTRY", "BLOB_ENTRY"):
        ka, _ = decode_idb_key(key_a, pos_a)
        kb, _ = decode_idb_key(key_b, pos_b)
        return compare_decoded_idb_keys(ka, kb)
    if kind == "INDEX_DATA":
        ika, pos_a = decode_idb_key(key_a, pos_a)
        ikb, pos_b = decode_idb_key(key_b, pos_b)
        c = compare_decoded_idb_keys(ika, ikb)
        if c != 0:
            return c
        # Prefix-only cursor bound keys may omit sequence_number & primary_key
        if pos_a >= len(key_a) and pos_b >= len(key_b):
            return 0
        if pos_a >= len(key_a):
            return -1
        if pos_b >= len(key_b):
            return 1
        seq_a, pos_a = decode_varint(key_a, pos_a)
        seq_b, pos_b = decode_varint(key_b, pos_b)
        has_pka = pos_a < len(key_a)
        has_pkb = pos_b < len(key_b)
        if not has_pka and not has_pkb:
            return _cmp(seq_a, seq_b)
        if not has_pka:
            return -1
        if not has_pkb:
            return 1
        pka, _ = decode_idb_key(key_a, pos_a)
        pkb, _ = decode_idb_key(key_b, pos_b)
        c2 = compare_decoded_idb_keys(pka, pkb)
        if c2 != 0:
            return c2
        return _cmp(seq_a, seq_b)
    return _cmp(key_a[pos_a:], key_b[pos_b:])


def encode_idb_key_path(key_path: None | str | list[str]) -> bytes:
    if key_path is None:
        return b"\x00\x00\x00"
    if isinstance(key_path, str):
        return b"\x00\x00\x01" + encode_string_with_length(key_path)
    if isinstance(key_path, list):
        return (
            b"\x00\x00\x02"
            + encode_varint(len(key_path))
            + b"".join(encode_string_with_length(p) for p in key_path)
        )
    raise TypeError("Unsupported key_path type")


def decode_idb_key_path(buf: bytes) -> None | str | list[str]:
    if len(buf) < 3 or buf[:2] != b"\x00\x00":
        return decode_utf16be(buf)
    kind = buf[2]
    if kind == 0:
        return None
    if kind == 1:
        s, end = decode_string_with_length(buf, 3)
        if end != len(buf):
            raise ValueError("Trailing bytes in String IDBKeyPath")
        return s
    if kind == 2:
        cnt, pos = decode_varint(buf, 3)
        items = []
        for _ in range(cnt):
            s, pos = decode_string_with_length(buf, pos)
            items.append(s)
        if pos != len(buf):
            raise ValueError("Trailing bytes in Array IDBKeyPath")
        return items
    raise ValueError(f"Invalid IDBKeyPath type byte: {kind}")


def encode_database_name_key(origin_identifier: str, db_name: str) -> bytes:
    return (
        encode_key_prefix(0, 0, 0)
        + b"\xc9"
        + encode_string_with_length(origin_identifier)
        + encode_string_with_length(db_name)
    )


def encode_object_store_metadata_key(db_id: int, os_id: int, meta_type: int) -> bytes:
    return (
        encode_key_prefix(db_id, 0, 0)
        + b"\x32"
        + encode_varint(os_id)
        + encode_byte(meta_type)
    )


def encode_index_metadata_key(
    db_id: int, os_id: int, idx_id: int, meta_type: int
) -> bytes:
    return (
        encode_key_prefix(db_id, 0, 0)
        + b"\x64"
        + encode_varint(os_id)
        + encode_varint(idx_id)
        + encode_byte(meta_type)
    )


def encode_object_store_data_key(
    db_id: int, os_id: int, primary_key: tuple[int, Any]
) -> bytes:
    return encode_key_prefix(db_id, os_id, 1) + encode_idb_key(*primary_key)


def encode_exists_entry_key(
    db_id: int, os_id: int, primary_key: tuple[int, Any]
) -> bytes:
    return encode_key_prefix(db_id, os_id, 2) + encode_idb_key(*primary_key)


def encode_blob_entry_key(
    db_id: int, os_id: int, primary_key: tuple[int, Any]
) -> bytes:
    return encode_key_prefix(db_id, os_id, 3) + encode_idb_key(*primary_key)


def encode_index_data_key(
    db_id: int,
    os_id: int,
    idx_id: int,
    index_key: tuple[int, Any],
    primary_key: tuple[int, Any] | None = None,
    sequence_number: int | None = 0,
) -> bytes:
    if idx_id < 30:
        raise ValueError("User index_id must be >= 30")
    out = bytearray(
        encode_key_prefix(db_id, os_id, idx_id) + encode_idb_key(*index_key)
    )
    if sequence_number is not None:
        out.extend(encode_varint(sequence_number))
        if primary_key is not None:
            out.extend(encode_idb_key(*primary_key))
    return bytes(out)


# ---------------------------------------------------------------------------
# §7 Part A: Pure-Stdlib Raw Snappy Codec (with <= 64 MiB anti-DoS ceiling)
# ---------------------------------------------------------------------------


def snappy_compress(raw: bytes) -> bytes:
    out = bytearray(encode_varint(len(raw)))
    n = len(raw)
    pos = 0
    lit_start = 0

    def flush_literals(end_pos: int) -> None:
        lit = raw[lit_start:end_pos]
        if not lit:
            return
        ln = len(lit) - 1
        if ln < 60:
            out.append((ln << 2) | 0x00)
        elif ln <= 0xFF:
            out.append((60 << 2) | 0x00)
            out.append(ln)
        else:
            out.append((61 << 2) | 0x00)
            out.extend(struct.pack("<H", ln))
        out.extend(lit)

    while pos < n:
        best_len = 0
        best_off = 0
        max_back = min(pos, 2047)
        if pos + 4 <= n and max_back >= 1:
            needle = raw[pos : pos + 4]
            search_start = pos - max_back
            cand = raw.rfind(needle, search_start, pos)
            if cand != -1:
                off = pos - cand
                mlen = 4
                while (
                    mlen < 11 and pos + mlen < n and raw[cand + mlen] == raw[pos + mlen]
                ):
                    mlen += 1
                best_len = mlen
                best_off = off
        if best_len >= 4:
            flush_literals(pos)
            tag = 0x01 | ((best_len - 4) << 2) | ((best_off >> 8) << 5)
            out.append(tag)
            out.append(best_off & 0xFF)
            pos += best_len
            lit_start = pos
        else:
            pos += 1
    flush_literals(n)
    return bytes(out)


def snappy_decompress(
    comp: bytes, max_uncompressed_bytes: int = MAX_SNAPPY_UNCOMPRESSED_BYTES
) -> bytes:
    """Pure-stdlib raw Snappy decompressor enforcing an anti-DoS size cap."""
    expected_len, pos = decode_varint(comp, 0)
    if expected_len > max_uncompressed_bytes:
        raise ValueError(
            f"Snappy uncompressed size {expected_len} > {max_uncompressed_bytes}"
        )
    out = bytearray()
    while pos < len(comp):
        tag = comp[pos]
        pos += 1
        tag_type = tag & 0x03
        if tag_type == 0x00:
            len_code = tag >> 2
            if len_code < 60:
                lit_len = len_code + 1
            else:
                extra_bytes = len_code - 59
                if pos + extra_bytes > len(comp):
                    raise ValueError("Truncated Snappy literal length")
                lit_len = int.from_bytes(comp[pos : pos + extra_bytes], "little") + 1
                pos += extra_bytes
            if pos + lit_len > len(comp):
                raise ValueError("Truncated Snappy literal payload")
            if len(out) + lit_len > expected_len:
                raise ValueError("Snappy output exceeds declared uncompressed length")
            out.extend(comp[pos : pos + lit_len])
            pos += lit_len
        else:
            if tag_type == 0x01:
                if pos >= len(comp):
                    raise ValueError("Truncated Snappy Copy-1")
                length = ((tag >> 2) & 0x07) + 4
                offset = ((tag >> 5) << 8) | comp[pos]
                pos += 1
            elif tag_type == 0x02:
                if pos + 2 > len(comp):
                    raise ValueError("Truncated Snappy Copy-2")
                length = (tag >> 2) + 1
                offset = int.from_bytes(comp[pos : pos + 2], "little")
                pos += 2
            else:
                if pos + 4 > len(comp):
                    raise ValueError("Truncated Snappy Copy-4")
                length = (tag >> 2) + 1
                offset = int.from_bytes(comp[pos : pos + 4], "little")
                pos += 4
            if offset <= 0 or offset > len(out):
                raise ValueError(f"Invalid Snappy back-reference offset {offset}")
            if len(out) + length > expected_len:
                raise ValueError("Snappy copy exceeds declared uncompressed length")
            for _ in range(length):
                out.append(out[-offset])
    if len(out) != expected_len:
        raise ValueError(f"Snappy length mismatch: {len(out)} != {expected_len}")
    return bytes(out)


# ---------------------------------------------------------------------------
# §5: Blink / V8 SerializedScriptValue & IDBValueWrapper Subset Wire Codec
# ---------------------------------------------------------------------------

BLINK_VERSION_TAG = 0xFF
BLINK_TRAILER_OFFSET_TAG = 0xFE
BLINK_TRAILER_REQUIRES_INTERFACES_TAG = 0xA0
BLINK_WIRE_VERSION_21 = 0x15
BLINK_WRAPPER_PSEUDO_VERSION = 0x11
BLINK_WRAP_REPLACE_WITH_BLOB = 0x01
BLINK_WRAP_COMPRESSED_WITH_SNAPPY = 0x02
MAX_WRAPPER_REENTRY_DEPTH = 2

V8_VERSION_TAG = 0xFF
V8_WIRE_VERSION_15 = 0x0F


def build_blink_v21_ssv(
    v8_body_without_header: bytes,
    required_interface_tags: list[int] | None = None,
    v8_version: int = V8_WIRE_VERSION_15,
) -> bytes:
    """Wraps a V8 v15/v16 payload inside a Blink wire-version 21 envelope with
    big-endian kTrailerOffsetTag header and optional interface trailer."""
    v8_stream = (
        bytes([V8_VERSION_TAG]) + encode_varint(v8_version) + v8_body_without_header
    )
    interfaces = list(dict.fromkeys(required_interface_tags or []))
    if interfaces:
        trailer = (
            bytes([BLINK_TRAILER_REQUIRES_INTERFACES_TAG])
            + struct.pack(">I", len(interfaces))
            + bytes(interfaces)
        )
        trailer_offset = 15 + len(v8_stream)
        trailer_size = len(trailer)
    else:
        trailer = b""
        trailer_offset = 0
        trailer_size = 0
    header = bytes(
        [BLINK_VERSION_TAG, BLINK_WIRE_VERSION_21, BLINK_TRAILER_OFFSET_TAG]
    ) + struct.pack(">QI", trailer_offset, trailer_size)
    return header + v8_stream + trailer


def wrap_ssv_with_snappy(ssv_bytes: bytes) -> bytes:
    return bytes(
        [
            BLINK_VERSION_TAG,
            BLINK_WRAPPER_PSEUDO_VERSION,
            BLINK_WRAP_COMPRESSED_WITH_SNAPPY,
        ]
    ) + snappy_compress(ssv_bytes)


def _unwrap_ssv_payload(
    payload: bytes,
    external_blobs: dict[int, bytes] | None = None,
    depth: int = 0,
    seen_blob_wrapper: bool = False,
) -> tuple[bytes, str]:
    if depth > MAX_WRAPPER_REENTRY_DEPTH:
        raise ValueError(
            f"IDBValueWrapper re-entry depth exceeds cap {MAX_WRAPPER_REENTRY_DEPTH}"
        )
    if (
        len(payload) >= 3
        and payload[0] == 0xFF
        and payload[1] == BLINK_WRAPPER_PSEUDO_VERSION
    ):
        if payload[2] == BLINK_WRAP_REPLACE_WITH_BLOB:
            if seen_blob_wrapper:
                raise ValueError("Nested FF 11 01 -> FF 11 01 blob wrapper rejected")
            blob_size, p2 = decode_varint(payload, 3)
            blob_idx, _ = decode_varint(payload, p2)
            if external_blobs is None or blob_idx not in external_blobs:
                raise KeyError(
                    f"Wrapped blob index {blob_idx} (size={blob_size}) not supplied"
                )
            ext_bytes = external_blobs[blob_idx]
            if len(ext_bytes) != blob_size:
                raise ValueError(
                    f"Wrapped blob size mismatch: {len(ext_bytes)} != {blob_size}"
                )
            inner, inner_mode = _unwrap_ssv_payload(
                ext_bytes,
                external_blobs=external_blobs,
                depth=depth + 1,
                seen_blob_wrapper=True,
            )
            return inner, f"blob_wrapped+{inner_mode}"
        if payload[2] == BLINK_WRAP_COMPRESSED_WITH_SNAPPY:
            if depth + 1 > MAX_WRAPPER_REENTRY_DEPTH:
                raise ValueError("Snappy wrapper exceeds max wrapper depth")
            decompressed = snappy_decompress(payload[3:])
            if (
                len(decompressed) >= 3
                and decompressed[0] == 0xFF
                and decompressed[1] == BLINK_WRAPPER_PSEUDO_VERSION
            ):
                raise ValueError("Invalid nested wrapper inside Snappy-compressed SSV")
            return decompressed, "snappy_compressed_ssv"
    return payload, "inline_raw_ssv"


def decode_object_store_data_value(
    raw: bytes, external_blobs: dict[int, bytes] | None = None
) -> dict[str, Any]:
    """Decodes an ObjectStoreData value: [version: VarInt][Blink/V8 SSV or Wrapper]."""
    version, pos = decode_varint(raw, 0)
    payload = raw[pos:]
    if (
        external_blobs is None
        and len(payload) >= 3
        and payload[:3]
        == bytes([0xFF, BLINK_WRAPPER_PSEUDO_VERSION, BLINK_WRAP_REPLACE_WITH_BLOB])
    ):
        blob_size, p2 = decode_varint(payload, 3)
        blob_idx, _ = decode_varint(payload, p2)
        return {
            "version": version,
            "wrapper_mode": "blob_wrapped",
            "wrapped_blob_size": blob_size,
            "wrapped_blob_index": blob_idx,
        }

    payload, wrapper_mode = _unwrap_ssv_payload(payload, external_blobs=external_blobs)

    if len(payload) < 2 or payload[0] != BLINK_VERSION_TAG:
        raise ValueError("Missing Blink kVersionTag 0xFF")
    blink_ver, bpos = decode_varint(payload, 1)
    trailer_interfaces: list[int] = []
    v8_limit = len(payload)
    if blink_ver >= 21:
        if bpos + 13 > len(payload) or payload[bpos] != BLINK_TRAILER_OFFSET_TAG:
            raise ValueError(
                "Blink v21+ stream missing 13-byte kTrailerOffsetTag header"
            )
        bpos += 1
        tr_off, tr_size = struct.unpack(">QI", payload[bpos : bpos + 12])
        bpos += 12
        if tr_size > 0 or tr_off > 0:
            if not (15 <= tr_off <= len(payload)) or tr_off + tr_size > len(payload):
                raise ValueError(
                    f"Out-of-bounds Blink trailer offset={tr_off} size={tr_size} "
                    f"for buffer len={len(payload)}"
                )
            if tr_size < 5:
                raise ValueError("Truncated non-empty Blink trailer")
            tr = payload[tr_off : tr_off + tr_size]
            if tr[0] != BLINK_TRAILER_REQUIRES_INTERFACES_TAG:
                raise ValueError("Unexpected Blink trailer tag")
            cnt = struct.unpack(">I", tr[1:5])[0]
            if 5 + cnt > len(tr):
                raise ValueError("Blink trailer interface count exceeds trailer_size")
            trailer_interfaces = list(tr[5 : 5 + cnt])
            v8_limit = tr_off

    if bpos >= v8_limit or payload[bpos] != V8_VERSION_TAG:
        raise ValueError("Missing V8 kVersion 0xFF")
    v8_buf = payload[:v8_limit]
    v8_ver, bpos = decode_varint(v8_buf, bpos + 1)
    refs: list[Any] = []

    def _read_v8_bigint_payload(cur: int) -> tuple[int, int]:
        bitfield, cur = decode_varint(v8_buf, cur)
        byte_len = bitfield >> 1
        if cur + byte_len > v8_limit:
            raise ValueError("Truncated V8 BigInt payload")
        mag = int.from_bytes(v8_buf[cur : cur + byte_len], "little")
        cur += byte_len
        return (-mag if (bitfield & 1) else mag), cur

    def _read_v8_string_tagged(cur: int) -> tuple[str, int]:
        while cur < v8_limit and v8_buf[cur] == 0x00:
            cur += 1
        if cur >= v8_limit:
            raise ValueError("Truncated V8/Blink stream")
        stag = v8_buf[cur]
        cur += 1
        if stag == ord('"'):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit:
                raise ValueError("Truncated V8 OneByteString")
            return v8_buf[cur : cur + ln].decode("latin-1"), cur + ln
        if stag == ord("S"):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit:
                raise ValueError("Truncated V8 Utf8String")
            return v8_buf[cur : cur + ln].decode("utf-8"), cur + ln
        if stag == ord("c"):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit or ln % 2 != 0:
                raise ValueError("Truncated or odd-length V8 TwoByteString")
            return v8_buf[cur : cur + ln].decode(
                "utf-16-le", "surrogatepass"
            ), cur + ln
        raise ValueError(
            f"Expected V8 StringTag at SSV byte offset {cur - 1}, got 0x{stag:02x}"
        )

    def maybe_wrap_array_buffer_view(backing_obj: Any, cur: int) -> tuple[Any, int]:
        """Implements V8 postfix ArrayBufferView ('V' / 0x56) dual-ref_id peek."""
        peek = cur
        while peek < v8_limit and v8_buf[peek] == 0x00:
            peek += 1
        if peek < v8_limit and v8_buf[peek] == ord("V"):
            cur = peek + 1
            if cur >= v8_limit:
                raise ValueError("Truncated V8/Blink stream")
            subtag = chr(v8_buf[cur])
            cur += 1
            byte_off, cur = decode_varint(v8_buf, cur)
            byte_len, cur = decode_varint(v8_buf, cur)
            flags = 0
            if v8_ver >= 14:
                flags, cur = decode_varint(v8_buf, cur)
            view_id = len(refs)
            view_obj = {
                "__type__": "ArrayBufferView",
                "subtag": subtag,
                "byte_offset": byte_off,
                "byte_length": byte_len,
                "flags": flags,
                "buffer": backing_obj,
                "__ref_id__": view_id,
            }
            refs.append(view_obj)
            return view_obj, cur
        return backing_obj, cur

    def read_v8_value(cur: int, depth: int = 0) -> tuple[Any, int]:
        if depth > MAX_RECURSION_DEPTH:
            raise ValueError(
                f"V8 nesting exceeds MAX_RECURSION_DEPTH ({MAX_RECURSION_DEPTH})"
            )
        while True:
            while cur < v8_limit and v8_buf[cur] == 0x00:
                cur += 1
            if cur >= v8_limit:
                raise ValueError("Truncated V8/Blink stream")
            if v8_buf[cur] == ord("?"):  # 0x3F kVerifyObjectCount (legacy no-op)
                _, cur = decode_varint(v8_buf, cur + 1)
                continue
            break
        tag = v8_buf[cur]
        cur += 1
        if tag == ord("0"):
            return None, cur
        if tag == ord("_"):
            return "__undefined__", cur
        if tag == ord("-"):  # 0x2D kTheHole (does NOT allocate ref_id)
            return "__the_hole__", cur
        if tag == ord("T"):
            return True, cur
        if tag == ord("F"):
            return False, cur
        if tag == ord("I"):
            return decode_zigzag32(v8_buf, cur)
        if tag == ord("U"):
            return decode_varint(v8_buf, cur)
        if tag == ord("N"):
            return decode_double(v8_buf, cur)
        if tag == ord("Z"):  # 0x5A BigInt primitive (does NOT allocate ref_id)
            return _read_v8_bigint_payload(cur)
        if tag == ord("D"):
            ms, cur = decode_double(v8_buf, cur)
            date_id = len(refs)
            date_obj = {"__type__": "Date", "epoch_ms": ms, "__ref_id__": date_id}
            refs.append(date_obj)
            return date_obj, cur
        if tag == ord("y"):  # 0x79 kTrueObject (0 payload bytes, allocates ref_id)
            box_id = len(refs)
            box_obj: dict[str, Any] = {
                "__type__": "BooleanObject",
                "value": True,
                "__ref_id__": box_id,
            }
            refs.append(box_obj)
            return box_obj, cur
        if tag == ord("x"):  # 0x78 kFalseObject (0 payload bytes, allocates ref_id)
            box_id = len(refs)
            box_obj = {
                "__type__": "BooleanObject",
                "value": False,
                "__ref_id__": box_id,
            }
            refs.append(box_obj)
            return box_obj, cur
        if tag == ord("n"):  # 0x6E kNumberObject (Double, allocates ref_id)
            num, cur = decode_double(v8_buf, cur)
            box_id = len(refs)
            box_obj = {
                "__type__": "NumberObject",
                "value": num,
                "__ref_id__": box_id,
            }
            refs.append(box_obj)
            return box_obj, cur
        if tag == ord("z"):  # 0x7A kBigIntObject (BigInt payload, allocates ref_id)
            bi_val, cur = _read_v8_bigint_payload(cur)
            box_id = len(refs)
            box_obj = {
                "__type__": "BigIntObject",
                "value": bi_val,
                "__ref_id__": box_id,
            }
            refs.append(box_obj)
            return box_obj, cur
        if tag == ord("s"):  # 0x73 kStringObject (StringTag, allocates ref_id)
            s_val, cur = _read_v8_string_tagged(cur)
            box_id = len(refs)
            box_obj = {
                "__type__": "StringObject",
                "value": s_val,
                "__ref_id__": box_id,
            }
            refs.append(box_obj)
            return box_obj, cur
        if tag == ord('"'):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit:
                raise ValueError("Truncated V8 OneByteString")
            return v8_buf[cur : cur + ln].decode("latin-1"), cur + ln
        if tag == ord("S"):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit:
                raise ValueError("Truncated V8 Utf8String")
            return v8_buf[cur : cur + ln].decode("utf-8"), cur + ln
        if tag == ord("c"):
            ln, cur = decode_varint(v8_buf, cur)
            if cur + ln > v8_limit or ln % 2 != 0:
                raise ValueError("Truncated or odd-length V8 TwoByteString")
            return v8_buf[cur : cur + ln].decode(
                "utf-16-le", "surrogatepass"
            ), cur + ln
        if tag == ord("B"):  # Fresh ArrayBuffer + optional postfix 'V'
            blen, cur = decode_varint(v8_buf, cur)
            if cur + blen > v8_limit:
                raise ValueError("Truncated V8 ArrayBuffer")
            buf_id = len(refs)
            buf_obj = {
                "__type__": "ArrayBuffer",
                "hex": v8_buf[cur : cur + blen].hex(),
                "__ref_id__": buf_id,
            }
            refs.append(buf_obj)
            cur += blen
            return maybe_wrap_array_buffer_view(buf_obj, cur)
        if tag == ord("o"):
            obj: dict[str, Any] = {}
            obj_id = len(refs)
            refs.append(obj)
            props = 0
            while True:
                while cur < v8_limit and v8_buf[cur] == 0x00:
                    cur += 1
                if cur >= v8_limit:
                    raise ValueError("Truncated V8/Blink stream")
                if v8_buf[cur] == ord("{"):
                    cur += 1
                    break
                k, cur = read_v8_value(cur, depth + 1)
                v, cur = read_v8_value(cur, depth + 1)
                obj[str(k)] = v
                props += 1
            expected_props, cur = decode_varint(v8_buf, cur)
            if expected_props != props:
                raise ValueError(
                    f"JSObject property count mismatch: {props} != {expected_props}"
                )
            obj["__ref_id__"] = obj_id
            return obj, cur
        if tag == ord(
            "A"
        ):  # BeginDenseJSArray (supports '-' holes + extra key/val props)
            length, cur = decode_varint(v8_buf, cur)
            arr_id = len(refs)
            arr_items: list[Any] = []
            extra_props: dict[str, Any] = {}
            arr_container: Any = arr_items
            refs.append(arr_container)
            for _ in range(length):
                elem, cur = read_v8_value(cur, depth + 1)
                arr_items.append(elem)
            prop_count = 0
            while True:
                while cur < v8_limit and v8_buf[cur] == 0x00:
                    cur += 1
                if cur >= v8_limit:
                    raise ValueError("Truncated V8/Blink stream")
                if v8_buf[cur] == ord("$"):
                    cur += 1
                    break
                pk, cur = read_v8_value(cur, depth + 1)
                pv, cur = read_v8_value(cur, depth + 1)
                extra_props[str(pk)] = pv
                prop_count += 1
            expected_props, cur = decode_varint(v8_buf, cur)
            end_len, cur = decode_varint(v8_buf, cur)
            if expected_props != prop_count or end_len != length:
                raise ValueError("DenseJSArray trailer property/length mismatch")
            if extra_props:
                return {
                    "__type__": "DenseJSArray",
                    "items": arr_items,
                    "properties": extra_props,
                    "__ref_id__": arr_id,
                }, cur
            return arr_items, cur
        if tag == ord("^"):
            ref_id, cur = decode_varint(v8_buf, cur)
            if ref_id >= len(refs):
                raise ValueError(f"Invalid V8 object reference ID {ref_id}")
            ref_token: dict[str, Any] = {"__ref__": ref_id}
            target = refs[ref_id]
            if isinstance(target, dict) and target.get("__type__") == "ArrayBuffer":
                return maybe_wrap_array_buffer_view(ref_token, cur)
            return ref_token, cur
        if tag == ord("\\"):
            if cur >= v8_limit:
                raise ValueError("Truncated V8/Blink stream")
            htag = v8_buf[cur]
            cur += 1
            if htag == ord("i"):
                idx, cur = decode_varint(v8_buf, cur)
                host_obj = {"__host__": "BlobIndex", "index": idx}
                refs.append(host_obj)
                return host_obj, cur
            if htag == ord("e"):
                idx, cur = decode_varint(v8_buf, cur)
                host_obj = {"__host__": "FileIndex", "index": idx}
                refs.append(host_obj)
                return host_obj, cur
            if htag == ord("K"):
                if cur >= v8_limit:
                    raise ValueError("Truncated V8/Blink stream")
                subtag = v8_buf[cur]
                cur += 1
                if subtag == 1:
                    alg_id, cur = decode_varint(v8_buf, cur)
                    key_len_bytes, cur = decode_varint(v8_buf, cur)
                    params: dict[str, Any] = {
                        "subtag": "AES",
                        "alg_id": alg_id,
                        "key_length_bytes": key_len_bytes,
                    }
                elif subtag == 2:
                    key_len_bytes, cur = decode_varint(v8_buf, cur)
                    hash_id, cur = decode_varint(v8_buf, cur)
                    params = {
                        "subtag": "HMAC",
                        "key_length_bytes": key_len_bytes,
                        "hash_id": hash_id,
                    }
                else:
                    raise ValueError(
                        f"Unsupported CryptoKey subtag 0x{subtag:02x} "
                        f"at SSV byte offset {cur - 1}"
                    )
                usages_mask, cur = decode_varint(v8_buf, cur)
                kdata_len, cur = decode_varint(v8_buf, cur)
                if cur + kdata_len > v8_limit:
                    raise ValueError("Truncated CryptoKey key_data")
                kdata = v8_buf[cur : cur + kdata_len]
                cur += kdata_len
                host_obj = {
                    "__host__": "CryptoKey",
                    **params,
                    "extractable": bool(usages_mask & 0x01),
                    "usages_mask": usages_mask,
                    "raw_key_hex": kdata.hex(),
                }
                refs.append(host_obj)
                return host_obj, cur
            raise ValueError(
                f"Unsupported Blink host tag 0x{htag:02x} at SSV byte offset {cur - 1}"
            )
        raise ValueError(
            f"Unsupported V8 tag 0x{tag:02x} at SSV byte offset {cur - 1}"
        )

    val, end_pos = read_v8_value(bpos, 0)
    if end_pos != v8_limit:
        raise ValueError(f"Unconsumed V8 bytes: {end_pos} != {v8_limit}")
    return {
        "version": version,
        "wrapper_mode": wrapper_mode,
        "blink_wire_version": blink_ver,
        "v8_wire_version": v8_ver,
        "trailer_interfaces": trailer_interfaces,
        "value": val,
    }


# ---------------------------------------------------------------------------
# §6: ExternalObject (Blob / File), Blob Journals & Hex Path Resolution
# ---------------------------------------------------------------------------

UTC_TZ = dt.timezone(dt.timedelta(0))
WINDOWS_EPOCH_UTC = dt.datetime(1601, 1, 1, tzinfo=UTC_TZ)


def iso_to_windows_epoch_microseconds(iso_utc: str) -> int:
    parsed = dt.datetime.strptime(iso_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC_TZ)
    delta = parsed - WINDOWS_EPOCH_UTC
    return int(delta.total_seconds() * 1_000_000)


def windows_epoch_microseconds_to_iso(us: int) -> str:
    ts = WINDOWS_EPOCH_UTC + dt.timedelta(microseconds=us)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def encode_external_objects(entries: list[dict[str, Any]]) -> bytes:
    out = bytearray()
    for item in entries:
        obj_type = int(item["object_type"])
        out.append(obj_type)
        if obj_type in (0, 1):
            blob_num = int(item["blob_number"])
            if blob_num < K_BLOB_GENERATOR_INITIAL_NUMBER:
                raise ValueError(
                    f"Allocated ExternalObject blob_number must be >= 2, got {blob_num}"
                )
            out.extend(encode_varint(blob_num))
            out.extend(encode_string_with_length(str(item["mime_type"])))
            out.extend(encode_varint(int(item["size"])))
            if obj_type == 1:
                out.extend(encode_string_with_length(str(item["file_name"])))
                out.extend(encode_varint(int(item["last_modified_win_us"])))
        elif obj_type == 2:
            out.extend(encode_binary(bytes(item["fsa_token"])))
        else:
            raise ValueError(f"Unknown ExternalObject type {obj_type}")
    return bytes(out)


def decode_external_objects(buf: bytes) -> list[dict[str, Any]]:
    pos = 0
    items: list[dict[str, Any]] = []
    while pos < len(buf):
        obj_type = buf[pos]
        pos += 1
        if obj_type in (0, 1):
            blob_num, pos = decode_varint(buf, pos)
            mime, pos = decode_string_with_length(buf, pos)
            size, pos = decode_varint(buf, pos)
            rec: dict[str, Any] = {
                "object_type": obj_type,
                "kind": "File" if obj_type == 1 else "Blob",
                "blob_number": blob_num,
                "mime_type": mime,
                "size": size,
            }
            if obj_type == 1:
                fname, pos = decode_string_with_length(buf, pos)
                win_us, pos = decode_varint(buf, pos)
                rec["file_name"] = fname
                rec["last_modified_win_us"] = win_us
                rec["last_modified_utc"] = windows_epoch_microseconds_to_iso(win_us)
            items.append(rec)
        elif obj_type == 2:
            tok, pos = decode_binary(buf, pos)
            items.append(
                {
                    "object_type": 2,
                    "kind": "FileSystemAccessHandle",
                    "fsa_token_hex": tok.hex(),
                }
            )
        else:
            raise ValueError(f"Invalid ExternalObject type {obj_type}")
    return items


def encode_blob_journal(pairs: list[tuple[int, int]]) -> bytes:
    """Encodes {database_id: VarInt, blob_number: VarInt} tuples. Note
    blob_number == K_ALL_BLOBS_NUMBER (1 -> 0x01) marks whole-DB blob cleanup."""
    return b"".join(
        encode_varint(db_id) + encode_varint(blob_num) for db_id, blob_num in pairs
    )


def decode_blob_journal(buf: bytes) -> list[tuple[int, int]]:
    pos = 0
    out: list[tuple[int, int]] = []
    while pos < len(buf):
        db_id, pos = decode_varint(buf, pos)
        blob_num, pos = decode_varint(buf, pos)
        out.append((db_id, blob_num))
    return out


def resolve_chromium_blob_relative_path(
    blob_store_dir: str, database_id: int, blob_number: int
) -> str:
    """Chromium file_path_util.cc GetBlobFileNameForKey (blob_number >= 2):
    <blob_dir>/<PRIx64(db_id)>/<%02x((blob_num & 0xff00) >> 8)>/<PRIx64(blob_num)>
    """
    if database_id < 1 or blob_number < K_BLOB_GENERATOR_INITIAL_NUMBER:
        raise ValueError(
            "Sidecar file resolution requires database_id >= 1 and blob_number >= 2"
        )
    db_hex = f"{database_id:x}"
    shard_hex = f"{(blob_number >> 8) & 0xFF:02x}"
    file_hex = f"{blob_number:x}"
    return f"{blob_store_dir.rstrip('/')}/{db_hex}/{shard_hex}/{file_hex}"


# ---------------------------------------------------------------------------
# §7 Part B: Chromium LevelDB 7-Byte WAL (FULL & Multi-Fragment) + .ldb SSTable
# ---------------------------------------------------------------------------

WAL_BLOCK_SIZE = 32768
WAL_HEADER_SIZE = 7
WAL_ZERO_TYPE = 0x00
WAL_FULL_TYPE = 0x01
WAL_FIRST_TYPE = 0x02
WAL_MIDDLE_TYPE = 0x03
WAL_LAST_TYPE = 0x04


def _build_crc32c_table() -> list[int]:
    poly = 0x82F63B78
    tbl = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
        tbl.append(crc)
    return tbl


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def leveldb_mask_crc32c(crc: int) -> int:
    return ((((crc >> 15) | (crc << 17)) & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF


def _pack_wal_physical_frame(rec_type: int, payload: bytes) -> bytes:
    if not (WAL_FULL_TYPE <= rec_type <= WAL_LAST_TYPE):
        raise ValueError(f"Invalid Chromium LevelDB WAL record_type: {rec_type}")
    crc = leveldb_mask_crc32c(crc32c(bytes([rec_type]) + payload))
    return struct.pack("<IHB", crc, len(payload), rec_type) + payload


def _encode_write_batch(
    base_sequence: int, ops: list[tuple[int, bytes, bytes]]
) -> bytes:
    batch_body = bytearray()
    for op_type, ukey, uval in ops:
        batch_body.append(op_type)
        batch_body.extend(encode_binary(ukey))
        if op_type == 0x01:
            batch_body.extend(encode_binary(uval))
        elif op_type != 0x00:
            raise ValueError(f"Unsupported WriteBatch tag {op_type}")
    return struct.pack("<QI", base_sequence, len(ops)) + bytes(batch_body)


def _decode_write_batch(batch: bytes) -> list[dict[str, Any]]:
    if len(batch) < 12:
        raise ValueError("Truncated 12-byte WriteBatch header")
    base_seq, count = struct.unpack("<QI", batch[:12])
    pos = 12
    records: list[dict[str, Any]] = []
    for idx in range(count):
        op_type = batch[pos]
        pos += 1
        ukey, pos = decode_binary(batch, pos)
        uval = b""
        if op_type == 0x01:
            uval, pos = decode_binary(batch, pos)
        elif op_type != 0x00:
            raise ValueError(f"Unknown WriteBatch op_type 0x{op_type:02x}")
        records.append(
            {
                "sequence": base_seq + idx,
                "value_type": op_type,
                "user_key": ukey,
                "user_value": uval,
            }
        )
    if pos != len(batch):
        raise ValueError("Trailing unparsed bytes in WriteBatch")
    return records


def encode_leveldb_wal_full_record(
    base_sequence: int, ops: list[tuple[int, bytes, bytes]]
) -> bytes:
    """Builds a 7-byte-header Chromium LevelDB .log FULL record (type=0x01)."""
    return _pack_wal_physical_frame(
        WAL_FULL_TYPE, _encode_write_batch(base_sequence, ops)
    )


def encode_leveldb_wal_fragmented_records(
    base_sequence: int, ops: list[tuple[int, bytes, bytes]], chunk_sizes: list[int]
) -> bytes:
    """Splits a single logical WriteBatch (12-byte header emitted once at the
    head of FIRST) across FIRST (0x02), optional MIDDLE (0x03), and LAST (0x04)
    7-byte physical LevelDB WAL frames."""
    batch = _encode_write_batch(base_sequence, ops)
    if len(chunk_sizes) < 2 or sum(chunk_sizes) != len(batch):
        raise ValueError("chunk_sizes must have >=2 parts summing to len(batch)")
    out = bytearray()
    pos = 0
    for idx, csize in enumerate(chunk_sizes):
        if idx == 0:
            rtype = WAL_FIRST_TYPE
        elif idx == len(chunk_sizes) - 1:
            rtype = WAL_LAST_TYPE
        else:
            rtype = WAL_MIDDLE_TYPE
        out.extend(_pack_wal_physical_frame(rtype, batch[pos : pos + csize]))
        pos += csize
    return bytes(out)


def decode_leveldb_wal_stream(stream: bytes) -> list[dict[str, Any]]:
    """Reassembles Chromium LevelDB 7-byte physical frames (FULL/FIRST/MIDDLE/LAST)
    across 32 KiB block boundaries; skips <7B block-tail padding and kZeroType
    pre-allocated zeros, and cleanly drops an uncommitted trailing fragment chain."""
    pos = 0
    n = len(stream)
    frag_buf: bytearray | None = None
    committed: list[dict[str, Any]] = []

    while pos < n:
        rem_in_block = WAL_BLOCK_SIZE - (pos % WAL_BLOCK_SIZE)
        if rem_in_block < WAL_HEADER_SIZE:
            pos += rem_in_block
            continue
        if pos + WAL_HEADER_SIZE > n:
            break
        masked_crc, length, rec_type = struct.unpack(
            "<IHB", stream[pos : pos + WAL_HEADER_SIZE]
        )
        if rec_type == WAL_ZERO_TYPE and masked_crc == 0 and length == 0:
            pos += WAL_HEADER_SIZE
            continue
        if not (WAL_FULL_TYPE <= rec_type <= WAL_LAST_TYPE):
            raise ValueError(
                f"Invalid Chromium LevelDB WAL record_type 0x{rec_type:02x} "
                f"(kMaxRecordType=4; RocksDB 0x05..0x08 frames are invalid here)"
            )
        if (
            length > rem_in_block - WAL_HEADER_SIZE
            or pos + WAL_HEADER_SIZE + length > n
        ):
            break  # Truncated uncommitted tail frame at crash EOF
        payload = stream[pos + WAL_HEADER_SIZE : pos + WAL_HEADER_SIZE + length]
        calc_crc = leveldb_mask_crc32c(crc32c(bytes([rec_type]) + payload))
        if masked_crc != calc_crc:
            raise ValueError(
                f"WAL CRC32C mismatch: 0x{masked_crc:08x} != 0x{calc_crc:08x}"
            )
        pos += WAL_HEADER_SIZE + length

        if rec_type == WAL_FULL_TYPE:
            if frag_buf is not None:
                raise ValueError("Unexpected FULL record inside open fragment chain")
            committed.extend(_decode_write_batch(payload))
        elif rec_type == WAL_FIRST_TYPE:
            if frag_buf is not None:
                raise ValueError("Unexpected nested FIRST record")
            frag_buf = bytearray(payload)
        elif rec_type == WAL_MIDDLE_TYPE:
            if frag_buf is None:
                raise ValueError("Orphan MIDDLE record without FIRST")
            frag_buf.extend(payload)
        elif rec_type == WAL_LAST_TYPE:
            if frag_buf is None:
                raise ValueError("Orphan LAST record without FIRST")
            frag_buf.extend(payload)
            committed.extend(_decode_write_batch(bytes(frag_buf)))
            frag_buf = None
    # If frag_buf is non-None at EOF, uncommitted trailing fragments are discarded.
    return committed


LEVELDB_SSTABLE_MAGIC = 0xDB4775248B80FB57


def pack_internal_key(user_key: bytes, sequence: int, value_type: int) -> bytes:
    tag = (sequence << 8) | (value_type & 0xFF)
    return user_key + struct.pack("<Q", tag)


def unpack_internal_key(ikey: bytes) -> tuple[bytes, int, int]:
    if len(ikey) < 8:
        raise ValueError("InternalKey shorter than 8-byte trailer")
    user_key = ikey[:-8]
    tag = struct.unpack("<Q", ikey[-8:])[0]
    return user_key, (tag >> 8), (tag & 0xFF)


def _encode_sstable_block_raw(
    entries: list[tuple[bytes, bytes]], restart_interval: int = 16
) -> bytes:
    buf = bytearray()
    restarts: list[int] = []
    prev_key = b""
    for idx, (ikey, val) in enumerate(entries):
        if idx % restart_interval == 0:
            restarts.append(len(buf))
            shared = 0
        else:
            max_sh = min(len(prev_key), len(ikey))
            shared = 0
            while shared < max_sh and prev_key[shared] == ikey[shared]:
                shared += 1
        unshared = len(ikey) - shared
        buf.extend(encode_varint(shared))
        buf.extend(encode_varint(unshared))
        buf.extend(encode_varint(len(val)))
        buf.extend(ikey[shared:])
        buf.extend(val)
        prev_key = ikey
    for r_off in restarts:
        buf.extend(struct.pack("<I", r_off))
    buf.extend(struct.pack("<I", len(restarts)))
    return bytes(buf)


def _decode_sstable_block_raw(raw: bytes) -> list[tuple[bytes, bytes]]:
    num_restarts = struct.unpack("<I", raw[-4:])[0]
    entries_limit = len(raw) - 4 * (1 + num_restarts)
    pos = 0
    prev_key = b""
    out: list[tuple[bytes, bytes]] = []
    while pos < entries_limit:
        shared, pos = decode_varint(raw, pos)
        unshared, pos = decode_varint(raw, pos)
        vlen, pos = decode_varint(raw, pos)
        ikey = prev_key[:shared] + raw[pos : pos + unshared]
        pos += unshared
        val = raw[pos : pos + vlen]
        pos += vlen
        out.append((ikey, val))
        prev_key = ikey
    return out


def _wrap_table_block(raw_block: bytes, use_snappy: bool) -> bytes:
    ctype = 0x01 if use_snappy else 0x00
    body = snappy_compress(raw_block) if use_snappy else raw_block
    masked = leveldb_mask_crc32c(crc32c(body + bytes([ctype])))
    return body + bytes([ctype]) + struct.pack("<I", masked)


def _unwrap_table_block(image: bytes, offset: int, size: int) -> bytes:
    body = image[offset : offset + size]
    ctype = image[offset + size]
    masked = struct.unpack("<I", image[offset + size + 1 : offset + size + 5])[0]
    expected = leveldb_mask_crc32c(crc32c(body + bytes([ctype])))
    if masked != expected:
        raise ValueError("SSTable block CRC32C mismatch")
    if ctype == 0x01:
        return snappy_decompress(body)
    if ctype == 0x00:
        return body
    raise ValueError(f"Unsupported SSTable compression type {ctype}")


def build_minimal_snappy_sstable(internal_entries: list[tuple[bytes, bytes]]) -> bytes:
    out = bytearray()
    data_raw = _encode_sstable_block_raw(internal_entries, restart_interval=16)
    data_off = 0
    data_chunk = _wrap_table_block(data_raw, use_snappy=True)
    data_size = len(data_chunk) - 5
    out.extend(data_chunk)

    meta_off = len(out)
    meta_raw = struct.pack("<II", 0, 1)
    meta_chunk = _wrap_table_block(meta_raw, use_snappy=False)
    meta_size = len(meta_chunk) - 5
    out.extend(meta_chunk)

    last_ikey = internal_entries[-1][0]
    data_handle = encode_varint(data_off) + encode_varint(data_size)
    idx_raw = _encode_sstable_block_raw([(last_ikey, data_handle)], restart_interval=1)
    idx_off = len(out)
    idx_chunk = _wrap_table_block(idx_raw, use_snappy=False)
    idx_size = len(idx_chunk) - 5
    out.extend(idx_chunk)

    handles = (
        encode_varint(meta_off)
        + encode_varint(meta_size)
        + encode_varint(idx_off)
        + encode_varint(idx_size)
    )
    footer = (
        handles
        + b"\x00" * (40 - len(handles))
        + struct.pack("<Q", LEVELDB_SSTABLE_MAGIC)
    )
    out.extend(footer)
    return bytes(out)


def parse_minimal_sstable(image: bytes) -> list[dict[str, Any]]:
    if len(image) < 48:
        raise ValueError("SSTable shorter than 48-byte footer")
    footer = image[-48:]
    magic = struct.unpack("<Q", footer[40:48])[0]
    if magic != LEVELDB_SSTABLE_MAGIC:
        raise ValueError(f"Invalid SSTable magic: 0x{magic:016x}")
    meta_off, pos = decode_varint(footer, 0)
    meta_size, pos = decode_varint(footer, pos)
    idx_off, pos = decode_varint(footer, pos)
    idx_size, _ = decode_varint(footer, pos)
    _ = _unwrap_table_block(image, meta_off, meta_size)
    idx_raw = _unwrap_table_block(image, idx_off, idx_size)
    out: list[dict[str, Any]] = []
    for _, handle_bytes in _decode_sstable_block_raw(idx_raw):
        d_off, hpos = decode_varint(handle_bytes, 0)
        d_size, _ = decode_varint(handle_bytes, hpos)
        d_raw = _unwrap_table_block(image, d_off, d_size)
        for ikey, val in _decode_sstable_block_raw(d_raw):
            ukey, seq, vtype = unpack_internal_key(ikey)
            out.append(
                {
                    "user_key": ukey,
                    "sequence": seq,
                    "value_type": vtype,
                    "user_value": val,
                }
            )
    return out


# ---------------------------------------------------------------------------
# 4 Independent Self-Contained Synthetic Hexadecimal Test Vectors (TV-01..04)
# ---------------------------------------------------------------------------


def _v8_onebyte_str(s: str) -> bytes:
    b = s.encode("latin-1")
    return b'"' + encode_varint(len(b)) + b


def _run_edge_case_invariant_tests() -> None:
    """Exercises B1..B10 edge-case invariants (packed DataVersion, WTF-16 lone
    surrogates, DenseJSArray '-' holes & extra props, postfix ArrayBufferView
    dual-ref_id, prefix-only IndexDataKey bounds, and guardrails)."""
    # B3: DataVersion 64-bit packing (15,21 -> 150000000f; 16,21 -> 1500000010)
    dv_15_21 = encode_data_format_version(15, 21)
    dv_16_21 = encode_data_format_version(16, 21)
    if dv_15_21 != bytes.fromhex("150000000f") or decode_data_format_version(
        dv_15_21
    ) != (15, 21):
        raise AssertionError("DataVersion (15, 21) 64-bit packing mismatch")
    if dv_16_21 != bytes.fromhex("1500000010") or decode_data_format_version(
        dv_16_21
    ) != (16, 21):
        raise AssertionError("DataVersion (16, 21) 64-bit packing mismatch")

    # B8: WTF-16 lone surrogate ordering (0xD800 < 0xE000; U+FFFD would invert)
    lone_surr = encode_object_store_data_key(1, 1, (IDB_KEY_STRING, "a\ud800"))
    bmp_priv = encode_object_store_data_key(1, 1, (IDB_KEY_STRING, "a\ue000"))
    if idb_cmp1_user_keys(lone_surr, bmp_priv) >= 0:
        raise AssertionError("WTF-16 lone surrogate 0xD800 must sort before 0xE000")
    dec_lone, _ = decode_idb_key(lone_surr, 4)
    if dec_lone[1] != "a\ud800":
        raise AssertionError("WTF-16 lone surrogate round-trip failed")

    # B9: DenseJSArray kTheHole ('-' 0x2D) + extra prop + postfix ArrayBufferView ('V')
    # Root JSObject (ref 0):
    #   arr: DenseArray len=2 [kTheHole '-', 42] with extra prop tag="ok" (ref 1)
    #   view: ArrayBuffer(b"\xaa\xbb") (ref 2) + postfix 'V' Uint8Array (ref 3)
    #   bufRef: ^2 (resolves to backing ArrayBuffer)
    #   viewRef: ^3 (resolves to Uint8Array view)
    dense_arr = (
        b"A\x02-I"
        + encode_zigzag32(42)
        + _v8_onebyte_str("tag")
        + _v8_onebyte_str("ok")
        + b"$\x01\x02"
    )
    ab_and_view = b"B\x02\xaa\xbbVB\x00\x02\x00"
    b9_v8 = (
        b"o"
        + _v8_onebyte_str("arr")
        + dense_arr
        + _v8_onebyte_str("view")
        + ab_and_view
        + _v8_onebyte_str("bufRef")
        + b"^\x02"
        + _v8_onebyte_str("viewRef")
        + b"^\x03"
        + b"{\x04"
    )
    b9_dec = decode_object_store_data_value(
        encode_varint(1) + build_blink_v21_ssv(b9_v8, v8_version=16)
    )
    if (
        b9_dec["v8_wire_version"] != 16
        or b9_dec["value"]["arr"]["items"] != ["__the_hole__", 42]
        or b9_dec["value"]["arr"]["properties"] != {"tag": "ok"}
        or b9_dec["value"]["view"]["__ref_id__"] != 3
        or b9_dec["value"]["view"]["buffer"]["__ref_id__"] != 2
        or b9_dec["value"]["bufRef"] != {"__ref__": 2}
        or b9_dec["value"]["viewRef"] != {"__ref__": 3}
    ):
        raise AssertionError(
            "B9 DenseJSArray hole/props or postfix ArrayBufferView dual-ref_id failed"
        )

    # B9: Prefix-only IndexDataKey cursor lower-bound comparison
    idx_prefix_only = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "GB29"), primary_key=None, sequence_number=None
    )
    idx_full = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "GB29"), (IDB_KEY_STRING, "INV-1"), 0
    )
    if idb_cmp1_user_keys(idx_prefix_only, idx_full) >= 0:
        raise AssertionError(
            "Prefix-only IndexDataKey lower bound must sort before full key"
        )

    # B9: ZigZag32 > 32-bit rejection & Blink trailer out-of-bounds rejection
    try:
        decode_zigzag32(encode_varint(0x100000000), 0)
        raise AssertionError("Expected ValueError for >32-bit ZigZag32")
    except ValueError:
        pass
    bad_trailer = b"\x01\xff\x15\xfe" + struct.pack(">QI", 999, 6) + b"\xff\x0f0"
    try:
        decode_object_store_data_value(bad_trailer)
        raise AssertionError("Expected ValueError for out-of-bounds Blink trailer")
    except ValueError:
        pass

    # B11: V8 Boxed Primitives ('y'=TrueObject 0B, 'x'=FalseObject 0B,
    #      'n'=NumberObject, 'z'=BigIntObject, 's'=StringObject), raw 'Z' BigInt,
    #      '?' kVerifyObjectCount no-op, and unknown-tag ('X') offset rejection.
    neg10_bigint_payload = encode_varint((8 << 1) | 1) + (10).to_bytes(8, "little")
    b11_v8 = (
        b"?\x06o"  # '?' kVerifyObjectCount(6) prefix + root JSObject (ref 0)
        + _v8_onebyte_str("b")
        + b"y"  # 0x79 TrueObject (0 payload bytes, ref 1)
        + _v8_onebyte_str("bf")
        + b"x"  # 0x78 FalseObject (0 payload bytes, ref 2)
        + _v8_onebyte_str("num")
        + b"n"
        + encode_double(12.5)  # 0x6E NumberObject (ref 3)
        + _v8_onebyte_str("bi")
        + b"z"
        + neg10_bigint_payload  # 0x7A BigIntObject(-10n) (ref 4)
        + _v8_onebyte_str("rawBi")
        + b"Z"
        + neg10_bigint_payload  # 0x5A primitive BigInt(-10n) (NO ref_id)
        + _v8_onebyte_str("str")
        + b"s"
        + _v8_onebyte_str("ok")  # 0x73 StringObject("ok") (ref 5)
        + _v8_onebyte_str("bRef")
        + b"^\x01"
        + _v8_onebyte_str("biRef")
        + b"^\x04"
        + _v8_onebyte_str("strRef")
        + b"^\x05"
        + b"{\x09"
    )
    b11_raw = encode_varint(1) + build_blink_v21_ssv(
        b11_v8, required_interface_tags=[ord("K")], v8_version=16
    )
    b11_dec = decode_object_store_data_value(b11_raw)
    b11_val = b11_dec["value"]
    if (
        b11_val["b"] != {"__type__": "BooleanObject", "value": True, "__ref_id__": 1}
        or b11_val["bf"]
        != {"__type__": "BooleanObject", "value": False, "__ref_id__": 2}
        or b11_val["num"]
        != {"__type__": "NumberObject", "value": 12.5, "__ref_id__": 3}
        or b11_val["bi"]
        != {"__type__": "BigIntObject", "value": -10, "__ref_id__": 4}
        or b11_val["rawBi"] != -10
        or b11_val["str"]
        != {"__type__": "StringObject", "value": "ok", "__ref_id__": 5}
        or b11_val["bRef"] != {"__ref__": 1}
        or b11_val["biRef"] != {"__ref__": 4}
        or b11_val["strRef"] != {"__ref__": 5}
    ):
        raise AssertionError("B11 boxed primitives / BigInt / ref_id decode mismatch")

    # Non-existent 'X' (0x58) tag MUST abort with byte offset in ValueError
    bad_x_raw = encode_varint(1) + build_blink_v21_ssv(b"X")
    try:
        decode_object_store_data_value(bad_x_raw)
        raise AssertionError("Expected ValueError on unrecognized V8 tag 'X' (0x58)")
    except ValueError as exc:
        if "0x58" not in str(exc) or "offset" not in str(exc):
            raise AssertionError(
                f"Unrecognized tag error missing hex/offset: {exc}"
            ) from exc

    # B12: Verify little-endian on-disk bytes of IEEE-754 -0.0 & canonicalization
    raw_neg_zero_le = struct.pack("<d", -0.0)
    if raw_neg_zero_le != bytes.fromhex("0000000000000080"):
        raise AssertionError("IEEE-754 -0.0 little-endian bit pattern mismatch")
    if encode_double(-0.0) != bytes.fromhex("0000000000000000"):
        raise AssertionError("-0.0 canonicalization to +0.0 failed")

    # Studio-04 ADV-RC3-01: Prefix-truncation sweep across composite V8/Blink/Host
    # records MUST uniformly raise ValueError (never raw IndexError).
    b9_raw = encode_varint(1) + build_blink_v21_ssv(b9_v8, v8_version=16)
    host_k_raw = encode_varint(1) + build_blink_v21_ssv(
        b"\\K\x01\x09\x10\x07\x10" + bytes(range(16)),
        required_interface_tags=[ord("K")],
    )
    for full_sample in (b9_raw, b11_raw, host_k_raw):
        for cut in range(len(full_sample)):
            try:
                decode_object_store_data_value(full_sample[:cut])
                raise AssertionError(
                    f"Expected ValueError on truncated stream prefix len={cut}"
                )
            except ValueError:
                pass


def build_and_verify_all_test_vectors() -> dict[str, str]:
    """Constructs, decodes, and asserts 4 independent synthetic test vectors
    (20 canonical sub-vectors), returning ID -> lowercase hex mappings."""
    _run_edge_case_invariant_tests()
    vectors: dict[str, str] = {}

    # -----------------------------------------------------------------------
    # TV-01: KeyPrefix Bit-Packing, 5 idb_cmp1 Inversions & Schema Metadata
    # -----------------------------------------------------------------------
    tv01_schema_key = encode_key_prefix(0, 0, 0) + b"\x00"
    tv01_schema_val = encode_int(5)
    tv01_dbname_key = encode_database_name_key(
        "https_portal.meridian-logistics.example_0", "settlement_ledger"
    )
    tv01_dbname_val = encode_int(1)
    tv01_os_name_key = encode_object_store_metadata_key(1, 1, 0)
    tv01_os_name_val = encode_utf16be("invoices")
    tv01_os_kp_key = encode_object_store_metadata_key(1, 1, 1)
    tv01_os_kp_val = encode_idb_key_path("invoiceId")

    if decode_key_prefix(tv01_schema_key)[0] != (0, 0, 0):
        raise AssertionError("SchemaKey prefix mismatch")
    if decode_int(tv01_schema_val) != 5 or decode_int(tv01_dbname_val) != 1:
        raise AssertionError("Metadata integer decode mismatch")
    if tv01_os_name_key != bytes.fromhex("00010000320100"):
        raise AssertionError("ObjectStore NAME key mismatch")
    if decode_utf16be(tv01_os_name_val) != "invoices":
        raise AssertionError("ObjectStore NAME value mismatch")
    if decode_idb_key_path(tv01_os_kp_val) != "invoiceId":
        raise AssertionError("ObjectStore KEY_PATH value mismatch")

    # Prove all 5 deterministic memcmp vs idb_cmp1 order inversions:
    # (1) Multi-byte LE KeyPrefix ID: db_id=512 (20 00 02...) vs db_id=257 (20 01 01...)
    kp_257 = encode_key_prefix(257, 1, 1) + encode_idb_key(IDB_KEY_NUMBER, 1.0)
    kp_512 = encode_key_prefix(512, 1, 1) + encode_idb_key(IDB_KEY_NUMBER, 1.0)
    if not (kp_512 < kp_257 and idb_cmp1_user_keys(kp_512, kp_257) > 0):
        raise AssertionError("Inversion 1 (multi-byte LE KeyPrefix) failed")

    # (2) Cross-type IDBKey tag: Number(18400.0) tag=0x03 vs String("INV") tag=0x01
    k_num = encode_object_store_data_key(1, 1, (IDB_KEY_NUMBER, 18400.0))
    k_str = encode_object_store_data_key(1, 1, (IDB_KEY_STRING, "INV"))
    if not (k_str < k_num and idb_cmp1_user_keys(k_num, k_str) < 0):
        raise AssertionError("Inversion 2 (Number vs String IDBKey tag) failed")

    # (3) Length-prefixed StringWithLength: "z" (01 00 7a) vs "bb" (02 00 62 00 62)
    k_bb = encode_object_store_data_key(1, 1, (IDB_KEY_STRING, "bb"))
    k_z = encode_object_store_data_key(1, 1, (IDB_KEY_STRING, "z"))
    if not (k_z < k_bb and idb_cmp1_user_keys(k_bb, k_z) < 0):
        raise AssertionError("Inversion 3 (StringWithLength prefix) failed")

    # (4) Multi-byte LEB128 VarInt metadata: os_id=256 (80 02) vs os_id=129 (81 01)
    meta_os_129 = encode_object_store_metadata_key(1, 129, 0)
    meta_os_256 = encode_object_store_metadata_key(1, 256, 0)
    if not (
        meta_os_256 < meta_os_129 and idb_cmp1_user_keys(meta_os_129, meta_os_256) < 0
    ):
        raise AssertionError(
            "Inversion 4 (LEB128 VarInt metadata os_id 129 vs 256) failed"
        )

    # (5) IndexDataKey wire order (index_key || seq || primary_key) vs comparator
    #     order (index_key -> primary_key -> seq): (seq=1, pk="B") vs (seq=2, pk="A")
    idx_seq1_pkb = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "SAME"), (IDB_KEY_STRING, "B"), sequence_number=1
    )
    idx_seq2_pka = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "SAME"), (IDB_KEY_STRING, "A"), sequence_number=2
    )
    if not (
        idx_seq1_pkb < idx_seq2_pka
        and idb_cmp1_user_keys(idx_seq2_pka, idx_seq1_pkb) < 0
    ):
        raise AssertionError(
            "Inversion 5 (IndexDataKey primary_key before sequence_number) failed"
        )

    vectors["TV-01-SCHEMA-KEY"] = tv01_schema_key.hex()
    vectors["TV-01-SCHEMA-VAL"] = tv01_schema_val.hex()
    vectors["TV-01-DBNAME-KEY"] = tv01_dbname_key.hex()
    vectors["TV-01-DBNAME-VAL"] = tv01_dbname_val.hex()
    vectors["TV-01-OSKP-KEY"] = tv01_os_kp_key.hex()
    vectors["TV-01-OSKP-VAL"] = tv01_os_kp_val.hex()

    # -----------------------------------------------------------------------
    # TV-02: ObjectStoreData, ExistsEntry Asymmetry (version=260), IndexData
    #        Staleness & Blink v21 / V8 v15 SSV with ObjectReference + CryptoKey
    # -----------------------------------------------------------------------
    pk_inv = (IDB_KEY_STRING, "INV-2026-0841")
    rec_version = 260
    tv02_osd_key = encode_object_store_data_key(1, 1, pk_inv)
    tv02_exists_key = encode_exists_entry_key(1, 1, pk_inv)
    tv02_exists_val = encode_int(rec_version)

    synth_aes_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    crypto_host_bytes = (
        b"\\K\x01"
        + encode_varint(9)
        + encode_varint(16)
        + encode_varint(7)
        + encode_varint(len(synth_aes_key))
        + synth_aes_key
    )
    beneficiary_obj = (
        b"o"
        + _v8_onebyte_str("iban")
        + _v8_onebyte_str("GB29NWBK60161331926819")
        + b"{"
        + encode_varint(1)
    )
    root_v8_obj = (
        b"o"
        + _v8_onebyte_str("invoiceId")
        + _v8_onebyte_str("INV-2026-0841")
        + _v8_onebyte_str("amountGbp")
        + b"N"
        + encode_double(18400.0)
        + _v8_onebyte_str("beneficiary")
        + beneficiary_obj
        + _v8_onebyte_str("payoutTarget")
        + b"^"
        + encode_varint(1)
        + _v8_onebyte_str("auditKey")
        + crypto_host_bytes
        + b"{"
        + encode_varint(5)
    )
    tv02_ssv = build_blink_v21_ssv(root_v8_obj, required_interface_tags=[ord("K")])
    tv02_osd_val = encode_varint(rec_version) + tv02_ssv

    decoded_tv02 = decode_object_store_data_value(tv02_osd_val)
    if (
        decoded_tv02["version"] != 260
        or decoded_tv02["blink_wire_version"] != 21
        or decoded_tv02["v8_wire_version"] != 15
        or decoded_tv02["trailer_interfaces"] != [0x4B]
        or decoded_tv02["value"]["payoutTarget"] != {"__ref__": 1}
        or decoded_tv02["value"]["auditKey"]["alg_id"] != 9
        or encode_varint(rec_version) != b"\x84\x02"
        or tv02_exists_val != b"\x04\x01"
    ):
        raise AssertionError("TV-02 decode verification failed")

    date_ref_v8 = (
        b"o"
        + _v8_onebyte_str("createdAt")
        + b"D"
        + encode_double(1763199000000.0)
        + _v8_onebyte_str("nested")
        + b"o{"
        + encode_varint(0)
        + _v8_onebyte_str("settledAt")
        + b"^"
        + encode_varint(1)
        + b"{"
        + encode_varint(3)
    )
    decoded_date_ref = decode_object_store_data_value(
        encode_varint(1) + build_blink_v21_ssv(date_ref_v8)
    )
    if (
        decoded_date_ref["value"]["createdAt"]["__ref_id__"] != 1
        or decoded_date_ref["value"]["nested"]["__ref_id__"] != 2
        or decoded_date_ref["value"]["settledAt"] != {"__ref__": 1}
    ):
        raise AssertionError("JSDate ('D') V8 reference table allocation check failed")

    snappy_inner = wrap_ssv_with_snappy(build_blink_v21_ssv(b"o{\x00"))
    blob_wrap_hdr = (
        bytes([0xFF, BLINK_WRAPPER_PSEUDO_VERSION, BLINK_WRAP_REPLACE_WITH_BLOB])
        + encode_varint(len(snappy_inner))
        + encode_varint(0)
    )
    ok_2hop = decode_object_store_data_value(
        encode_varint(1) + blob_wrap_hdr, external_blobs={0: snappy_inner}
    )
    if ok_2hop["wrapper_mode"] != "blob_wrapped+snappy_compressed_ssv":
        raise AssertionError("Valid 2-hop FF 11 01 -> FF 11 02 unwrap failed")
    bad_cyclic_blob = (
        bytes([0xFF, BLINK_WRAPPER_PSEUDO_VERSION, BLINK_WRAP_REPLACE_WITH_BLOB])
        + encode_varint(5)
        + encode_varint(0)
    )
    try:
        decode_object_store_data_value(
            encode_varint(1) + bad_cyclic_blob, external_blobs={0: bad_cyclic_blob}
        )
        raise AssertionError(
            "Expected ValueError on nested FF 11 01 -> FF 11 01 wrapper"
        )
    except ValueError:
        pass

    tv02_idx_stale_key = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "GB82WEST12345698765432"), pk_inv, 0
    )
    tv02_idx_stale_val = encode_varint(259) + encode_idb_key(*pk_inv)
    tv02_idx_live_key = encode_index_data_key(
        1, 1, 30, (IDB_KEY_STRING, "GB29NWBK60161331926819"), pk_inv, 0
    )
    tv02_idx_live_val = encode_varint(260) + encode_idb_key(*pk_inv)

    if idb_cmp1_user_keys(tv02_idx_live_key, tv02_idx_stale_key) >= 0:
        raise AssertionError(
            "Expected GB29... < GB82... in IndexDataKey idb_cmp1 order"
        )
    stale_ver, spos = decode_varint(tv02_idx_stale_val, 0)
    live_ver, lpos = decode_varint(tv02_idx_live_val, 0)
    if stale_ver == decode_int(tv02_exists_val) or live_ver != decode_int(
        tv02_exists_val
    ):
        raise AssertionError("IndexData version staleness check failed")
    if (
        decode_idb_key(tv02_idx_live_val, lpos)[0] != pk_inv
        or decode_idb_key(tv02_idx_stale_val, spos)[0] != pk_inv
    ):
        raise AssertionError("IndexData primary key payload mismatch")

    vectors["TV-02-OSD-KEY"] = tv02_osd_key.hex()
    vectors["TV-02-OSD-VAL"] = tv02_osd_val.hex()
    vectors["TV-02-EXISTS-KEY"] = tv02_exists_key.hex()
    vectors["TV-02-EXISTS-VAL"] = tv02_exists_val.hex()
    vectors["TV-02-IDX-LIVE-KEY"] = tv02_idx_live_key.hex()
    vectors["TV-02-IDX-LIVE-VAL"] = tv02_idx_live_val.hex()

    # -----------------------------------------------------------------------
    # TV-03: Snappy-Compressed IDBValueWrapper (0xFF 0x11 0x02), Host FileIndex,
    #        BlobEntryKey (index_id=3), Journals & Hexadecimal Path Resolution
    # -----------------------------------------------------------------------
    file_v8_obj = (
        b"o"
        + _v8_onebyte_str("attachment")
        + b"\\e"
        + encode_varint(0)
        + _v8_onebyte_str("note")
        + _v8_onebyte_str("MERIDIAN-AUDIT-REF-0841-MERIDIAN-AUDIT-REF-0841")
        + b"{"
        + encode_varint(2)
    )
    tv03_inner_ssv = build_blink_v21_ssv(
        file_v8_obj, required_interface_tags=[ord("e")]
    )
    tv03_osd_val = encode_varint(260) + wrap_ssv_with_snappy(tv03_inner_ssv)
    decoded_tv03_osd = decode_object_store_data_value(tv03_osd_val)
    if (
        decoded_tv03_osd["wrapper_mode"] != "snappy_compressed_ssv"
        or decoded_tv03_osd["trailer_interfaces"] != [0x65]
        or decoded_tv03_osd["value"]["attachment"]
        != {"__host__": "FileIndex", "index": 0}
    ):
        raise AssertionError("TV-03 Snappy SSV decode mismatch")

    for tv_sample in (tv02_osd_val, tv03_osd_val):
        for cut in range(len(tv_sample)):
            try:
                decode_object_store_data_value(tv_sample[:cut])
                raise AssertionError(
                    f"Expected ValueError on truncated TV stream len={cut}"
                )
            except ValueError:
                pass

    win_us = iso_to_windows_epoch_microseconds("2026-11-15T09:30:00Z")
    if win_us != 13439208600000000:
        raise AssertionError("Windows epoch timestamp mismatch")
    tv03_blob_key = encode_blob_entry_key(1, 1, pk_inv)
    tv03_blob_val = encode_external_objects(
        [
            {
                "object_type": 1,
                "blob_number": 270,
                "mime_type": "application/pdf",
                "size": 49152,
                "file_name": "remittance_INV-2026-0841.pdf",
                "last_modified_win_us": win_us,
            }
        ]
    )
    decoded_ext = decode_external_objects(tv03_blob_val)
    if (
        decoded_ext[0]["blob_number"] != 270
        or decoded_ext[0]["last_modified_utc"] != "2026-11-15T09:30:00Z"
    ):
        raise AssertionError("ExternalObject decode mismatch")

    resolved_path = resolve_chromium_blob_relative_path(
        "https_portal.meridian-logistics.example_0.indexeddb.blob", 1, 270
    )
    if (
        resolved_path
        != "https_portal.meridian-logistics.example_0.indexeddb.blob/1/01/10e"
    ):
        raise AssertionError("Hex sidecar path resolution mismatch")

    tv03_journal_key = encode_key_prefix(0, 0, 0) + b"\x04"
    tv03_journal_val = encode_blob_journal([(1, 270)])
    if decode_blob_journal(tv03_journal_val) != [(1, 270)]:
        raise AssertionError("ActiveBlobJournal decode mismatch")

    # B2: Verify kAllBlobsNumber = 1 (single byte 0x01) & negative rejection
    all_blobs_journal = encode_blob_journal([(2, K_ALL_BLOBS_NUMBER)])
    if all_blobs_journal != bytes.fromhex("0201"):
        raise AssertionError("kAllBlobsNumber = 1 single-byte 0x01 encoding mismatch")
    if decode_blob_journal(all_blobs_journal) != [(2, 1)]:
        raise AssertionError("kAllBlobsNumber journal decode mismatch")
    try:
        encode_varint(-1)
        raise AssertionError(
            "EncodeVarInt must reject negative integers (kInvalidBlobNumber=-1)"
        )
    except ValueError:
        pass

    vectors["TV-03-OSD-SNAPPY-VAL"] = tv03_osd_val.hex()
    vectors["TV-03-BLOB-KEY"] = tv03_blob_key.hex()
    vectors["TV-03-BLOB-VAL"] = tv03_blob_val.hex()
    vectors["TV-03-JOURNAL-KEY"] = tv03_journal_key.hex()
    vectors["TV-03-JOURNAL-VAL"] = tv03_journal_val.hex()

    # -----------------------------------------------------------------------
    # TV-04: Chromium LevelDB 7-Byte WAL (Single FULL 0x01 & Multi-Fragment
    #        FIRST 0x02 + LAST 0x04) + Snappy .ldb SSTable Tombstone Recovery
    # -----------------------------------------------------------------------
    pk_deleted = (IDB_KEY_STRING, "INV-2026-0839")
    pk_active = (IDB_KEY_STRING, "INV-2026-0840")
    ukey_deleted = encode_object_store_data_key(1, 1, pk_deleted)
    ukey_active = encode_object_store_data_key(1, 1, pk_active)

    old_v8 = (
        b"o"
        + _v8_onebyte_str("iban")
        + _v8_onebyte_str("GB82WEST12345698765432")
        + b"{"
        + encode_varint(1)
    )
    old_osd_val = encode_varint(12) + build_blink_v21_ssv(old_v8)

    active_v8 = (
        b"o"
        + _v8_onebyte_str("iban")
        + _v8_onebyte_str("GB29NWBK60161331926819")
        + b"{"
        + encode_varint(1)
    )
    active_osd_val = encode_varint(13) + build_blink_v21_ssv(active_v8)

    wal_ops = [
        (0x01, ukey_active, active_osd_val),
        (0x00, ukey_deleted, b""),
    ]
    tv04_wal_frame = encode_leveldb_wal_full_record(500, wal_ops)
    wal_recs = decode_leveldb_wal_stream(tv04_wal_frame)
    if (
        len(wal_recs) != 2
        or wal_recs[0]["sequence"] != 500
        or wal_recs[1]["value_type"] != 0x00
    ):
        raise AssertionError("7B FULL WAL frame decode mismatch")

    # Multi-fragment Chromium LevelDB WAL record: FIRST (0x02, 64B) + LAST (0x04, 68B)
    # Also test that a trailing incomplete FIRST without LAST is safely discarded!
    tv04_wal_frag = encode_leveldb_wal_fragmented_records(500, wal_ops, [64, 68])
    frag_recs = decode_leveldb_wal_stream(tv04_wal_frag)
    if frag_recs != wal_recs:
        raise AssertionError(
            "Multi-fragment FIRST(0x02)+LAST(0x04) WAL reassembly mismatch"
        )
    dangling_tail = _pack_wal_physical_frame(WAL_FIRST_TYPE, b"\xf6\x01" + b"\x00" * 14)
    if decode_leveldb_wal_stream(tv04_wal_frag + dangling_tail) != wal_recs:
        raise AssertionError(
            "Trailing incomplete WAL fragment chain must not invalidate prior ops"
        )

    sstable_entries = [
        (pack_internal_key(ukey_deleted, 501, 0x00), b""),
        (pack_internal_key(ukey_deleted, 420, 0x01), old_osd_val),
        (pack_internal_key(ukey_active, 500, 0x01), active_osd_val),
    ]
    tv04_sstable = build_minimal_snappy_sstable(sstable_entries)
    parsed_sst = parse_minimal_sstable(tv04_sstable)

    by_ukey: dict[bytes, list[dict[str, Any]]] = {}
    for entry in parsed_sst:
        by_ukey.setdefault(entry["user_key"], []).append(entry)
    for rows in by_ukey.values():
        rows.sort(key=lambda r: r["sequence"], reverse=True)

    if by_ukey[ukey_deleted][0]["value_type"] != 0x00:
        raise AssertionError(
            "Expected top observation on INV-2026-0839 to be tombstone"
        )
    recovered_old = decode_object_store_data_value(
        by_ukey[ukey_deleted][1]["user_value"]
    )
    live_active = decode_object_store_data_value(by_ukey[ukey_active][0]["user_value"])
    if (
        recovered_old["value"]["iban"] != "GB82WEST12345698765432"
        or live_active["value"]["iban"] != "GB29NWBK60161331926819"
    ):
        raise AssertionError("SSTable historical/live value recovery mismatch")

    vectors["TV-04-WAL-FRAME"] = tv04_wal_frame.hex()
    vectors["TV-04-WAL-FRAGMENTED"] = tv04_wal_frag.hex()
    vectors["TV-04-SSTABLE"] = tv04_sstable.hex()

    return vectors


def verify_document_hex_blocks(
    doc_path: pathlib.Path, expected_vectors: dict[str, str]
) -> int:
    """Parses `- TV-XX-...: <hex>` lines (with or without backticks) inside
    Markdown or plain-text specification files and asserts 100% bit-exactness."""
    text = doc_path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"^\s*-\s*`?([A-Z0-9-]+)`?\s*:\s*`?([0-9a-fA-F]+)`?\s*$", re.MULTILINE
    )
    found: dict[str, str] = {}
    for match in pattern.finditer(text):
        vid, hex_str = match.group(1), match.group(2).lower()
        found[vid] = hex_str
    missing = sorted(set(expected_vectors) - set(found))
    if missing:
        raise AssertionError(f"{doc_path.name} missing canonical vector IDs: {missing}")
    for vid, exp_hex in expected_vectors.items():
        if found[vid] != exp_hex:
            raise AssertionError(
                f"Hex mismatch in {doc_path.name} for {vid}:\n"
                f"  doc : {found[vid]}\n  calc: {exp_hex}"
            )
    return len(expected_vectors)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Chromium IndexedDB v1.0 synthetic hex test vectors."
    )
    parser.add_argument(
        "--dump-json",
        action="store_true",
        help="Print all 20 canonical hex sub-vectors as JSON and exit.",
    )
    parser.add_argument(
        "--doc",
        action="append",
        default=[],
        help="Additional Markdown or text specification file path to cross-check.",
    )
    args = parser.parse_args(argv)

    vectors = build_and_verify_all_test_vectors()
    if args.dump_json:
        print(json.dumps(vectors, indent=2))
        return 0

    here = pathlib.Path(__file__).resolve().parent
    candidates: list[pathlib.Path] = []
    for default_name in (
        "SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md",
        "SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1_EN.md",
    ):
        p = here / default_name
        if p.is_file():
            candidates.append(p)
    for extra in args.doc:
        ep = pathlib.Path(extra).expanduser().resolve()
        if not ep.is_file():
            raise FileNotFoundError(f"Requested --doc file not found: {ep}")
        if ep not in candidates:
            candidates.append(ep)

    checked_docs: list[str] = []
    for candidate in candidates:
        cnt = verify_document_hex_blocks(candidate, vectors)
        checked_docs.append(f"{candidate.name} ({cnt}/{len(vectors)})")

    suffix = f" and cross-checked {', '.join(checked_docs)}." if checked_docs else "."
    print(
        f"PASS: verified {len(vectors)} synthetic hexadecimal sub-vectors "
        f"across TV-01..TV-04{suffix}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
