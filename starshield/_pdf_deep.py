# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Clean-room ISO 32000-1 deep PDF structural forensics analyzer.

Provides deterministic, zero-dependency, zero-AI inspection of:
  1. Classic xref tables, hybrid /XRefStm, and Cross-Reference Streams (/Type /XRef)
     including ISO 32000-1 §7.4.4.4 PNG Row Predictor (>= 10) & TIFF Predictor (2) unfiltering.
  2. Exact Type-2 Object Stream (/ObjStm) resolution honoring /First, /N, and /Extends
     strictly via XRef entries (never blindly taking last file occurrence), with bounded
     zlib.decompressobj decompression against zip bombs.
  3. Honest encryption detection (/Encrypt -> ENCRYPTED_UNSUPPORTED without false tampering).
  4. Revision-level incremental diff classification:
       - LINEARIZATION_HEADER
       - METADATA_OR_ANNOT_ONLY
       - SIGNATURE_ADDITION
       - CONTENT_STREAM_OR_GLYPH_MUTATION
  5. High-signal font forensics:
       - Incremental-revision-only font subset injection (ABCDEF+Font)
       - /FirstChar /LastChar /Widths consistency & out-of-range glyph code checks
       - /ToUnicode CMap mapping conflicts and deceptive ASCII digit/currency remapping
"""

from __future__ import annotations

import re
import zlib
from typing import Any, Dict, List, Tuple

MAX_REVISIONS_DEEP = 64
MAX_XREF_ENTRIES_PER_REV = 200_000
MAX_OBJSTM_DECOMPRESSED_BYTES = 8 * 1024 * 1024
MAX_OBJSTM_EXTENDS_DEPTH = 16
MAX_CONTENT_DECOMPRESSED_BYTES = 4 * 1024 * 1024
MAX_FONT_INSPECTIONS = 256

_WS = b" \t\r\n\x0c\x00"
_DELIM = b"()<>[]{}/%"
_WS_OR_DELIM = _WS + _DELIM

_OBJ_HEADER_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")
_REF_RE = re.compile(rb"(\d+)\s+(\d+)\s+R\b")
_SUBSET_FONT_RE = re.compile(rb"/([A-Z]{6})\+([A-Za-z0-9_\-,]+)")
_INT_RE = re.compile(rb"(-?\d+)")
_BFCHAR_BLOCK_RE = re.compile(rb"beginbfchar(.*?)endbfchar", re.DOTALL)
_BFRANGE_BLOCK_RE = re.compile(rb"beginbfrange(.*?)endbfrange", re.DOTALL)
_HEX_TOKEN_RE = re.compile(rb"<([0-9A-Fa-f\s]+)>")
_TJ_STRING_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|<([0-9A-Fa-f\s]+)>\s*Tj", re.DOTALL)
_TJ_ARRAY_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)


def _bounded_flate_decompress(comp: bytes, max_bytes: int) -> Tuple[bytes | None, str | None]:
    """Decompress FlateDecode bytes using zlib.decompressobj with strict output byte cap."""
    dobj = zlib.decompressobj()
    try:
        out = dobj.decompress(comp, max_bytes + 1)
        if len(out) > max_bytes or dobj.unconsumed_tail:
            return None, "FLATEDECODE_LIMIT_EXCEEDED"
        tail = dobj.flush(max(1, max_bytes - len(out) + 1))
        if len(out) + len(tail) > max_bytes:
            return None, "FLATEDECODE_LIMIT_EXCEEDED"
        return out + tail, None
    except zlib.error:
        return None, "FLATEDECODE_CORRUPT"


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _apply_pdf_predictor(
    data: bytes,
    predictor: int,
    columns: int = 1,
    colors: int = 1,
    bpc: int = 8,
) -> bytes | None:
    """Undo ISO 32000-1 §7.4.4.4 TIFF Predictor (2) or PNG Row Predictor (10..15)."""
    if predictor <= 1:
        return data
    if columns < 1 or colors < 1 or bpc not in (1, 2, 4, 8, 16):
        return None
    bpp = max(1, (colors * bpc + 7) // 8)
    row_bytes = max(1, (columns * colors * bpc + 7) // 8)

    if predictor == 2:
        # TIFF horizontal differencing (8-bit common path)
        if bpc != 8:
            return data
        out = bytearray()
        for off in range(0, len(data), row_bytes):
            row = bytearray(data[off : off + row_bytes])
            for i in range(bpp, len(row)):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
            out.extend(row)
        return bytes(out)

    if 10 <= predictor <= 15:
        stride = row_bytes + 1
        if len(data) == 0 or len(data) % stride != 0:
            return None
        out = bytearray()
        prev = bytearray(row_bytes)
        n_rows = len(data) // stride
        for r in range(n_rows):
            base = r * stride
            filt = data[base]
            row = bytearray(data[base + 1 : base + stride])
            if filt == 0:  # None
                pass
            elif filt == 1:  # Sub
                for i in range(bpp, row_bytes):
                    row[i] = (row[i] + row[i - bpp]) & 0xFF
            elif filt == 2:  # Up
                for i in range(row_bytes):
                    row[i] = (row[i] + prev[i]) & 0xFF
            elif filt == 3:  # Average
                for i in range(row_bytes):
                    left = row[i - bpp] if i >= bpp else 0
                    row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
            elif filt == 4:  # Paeth
                for i in range(row_bytes):
                    left = row[i - bpp] if i >= bpp else 0
                    up = prev[i]
                    ul = prev[i - bpp] if i >= bpp else 0
                    row[i] = (row[i] + _paeth(left, up, ul)) & 0xFF
            else:
                return None
            out.extend(row)
            prev = row
        return bytes(out)

    return None


def _extract_balanced_dict(buf: bytes, start: int) -> Tuple[bytes | None, int]:
    """Extract the balanced `<< ... >>` dictionary starting at or after `start`."""
    pos = buf.find(b"<<", start)
    if pos == -1:
        return None, -1
    depth = 0
    i = pos
    n = len(buf)
    in_str = 0
    while i < n:
        ch = buf[i]
        if in_str > 0:
            if ch == 0x5C:  # backslash escape
                i += 2
                continue
            if ch == 0x28:
                in_str += 1
            elif ch == 0x29:
                in_str -= 1
            i += 1
            continue
        if ch == 0x28:
            in_str = 1
            i += 1
            continue
        if ch == 0x25:  # comment
            nl = buf.find(b"\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if i + 1 < n and buf[i : i + 2] == b"<<":
            depth += 1
            i += 2
            continue
        if i + 1 < n and buf[i : i + 2] == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                return buf[pos:i], i
            continue
        i += 1
    return None, -1


def _dict_int(d: bytes, key: bytes) -> int | None:
    m = re.search(re.escape(key) + rb"(?=[\s/\[\(<])\s*(-?\d+)\b(?!\s+\d+\s+R\b)", d)
    return int(m.group(1)) if m else None


def _extract_subdict_for_key(d: bytes, key: bytes) -> bytes | None:
    """Return balanced `<< ... >>` immediately following `key` (ignoring `key null` or indirect refs)."""
    m = re.search(re.escape(key) + rb"(?=[\s<])", d)
    if not m:
        return None
    p = m.end()
    n = len(d)
    while p < n and d[p] in _WS:
        p += 1
    if d[p : p + 2] != b"<<":
        return None
    sub, _ = _extract_balanced_dict(d, p)
    return sub


def _dict_int_array(d: bytes, key: bytes) -> List[int] | None:
    m = re.search(re.escape(key) + rb"\s*\[([^\]]*)\]", d, re.DOTALL)
    if not m:
        return None
    return [int(x) for x in _INT_RE.findall(m.group(1))]


def _dict_name(d: bytes, key: bytes) -> bytes | None:
    m = re.search(re.escape(key) + rb"\s*/([A-Za-z0-9_\-+#.]+)", d)
    return m.group(1) if m else None


def _dict_ref(d: bytes, key: bytes) -> int | None:
    m = re.search(re.escape(key) + rb"\s*(\d+)\s+\d+\s+R\b", d)
    return int(m.group(1)) if m else None


def _dict_refs_all(d: bytes, key: bytes) -> List[int]:
    """Return referenced object numbers from `/Key N G R` or `/Key [N1 G1 R ...]`."""
    m_single = re.search(re.escape(key) + rb"\s*(\d+)\s+\d+\s+R\b", d)
    if m_single:
        return [int(m_single.group(1))]
    m_arr = re.search(re.escape(key) + rb"\s*\[([^\]]*)\]", d, re.DOTALL)
    if m_arr:
        return [int(x.group(1)) for x in _REF_RE.finditer(m_arr.group(1))]
    return []


def _read_indirect_object_at(raw: bytes, offset: int) -> Tuple[int | None, bytes | None, bytes | None]:
    """
    Read indirect object at `offset`, returning (obj_num, header_or_body_bytes, stream_raw_bytes).
    If the object has a stream, returns (obj_num, dict_bytes, stream_bytes);
    otherwise returns (obj_num, obj_body_bytes, None).
    """
    n = len(raw)
    if offset < 0 or offset >= n:
        return None, None, None
    window = raw[offset : min(n, offset + 128)]
    m = _OBJ_HEADER_RE.match(window.lstrip(_WS))
    if not m:
        return None, None, None
    lead_ws = len(window) - len(window.lstrip(_WS))
    obj_num = int(m.group(1))
    body_pos = offset + lead_ws + m.end()

    # Skip whitespace
    while body_pos < n and raw[body_pos] in _WS:
        body_pos += 1

    if raw[body_pos : body_pos + 2] == b"<<":
        dict_bytes, after_dict = _extract_balanced_dict(raw, body_pos)
        if dict_bytes is None:
            return obj_num, None, None
        p = after_dict
        while p < n and raw[p] in _WS:
            p += 1
        if raw[p : p + 6] == b"stream" and (p + 6 < n and raw[p + 6] in (0x0A, 0x0D)):
            s_start = p + 8 if raw[p + 6 : p + 8] == b"\r\n" else p + 7
            decl_len = _dict_int(dict_bytes, b"/Length")
            s_end = -1
            if decl_len is not None and 0 <= decl_len <= n - s_start:
                cand = s_start + decl_len
                ws_p = cand
                while ws_p < min(n, cand + 32) and raw[ws_p] in _WS:
                    ws_p += 1
                if raw[ws_p : ws_p + 9] == b"endstream":
                    s_end = cand
            if s_end == -1:
                es = raw.find(b"endstream", s_start)
                if es == -1:
                    return obj_num, dict_bytes, None
                s_end = es
                if s_end >= s_start + 2 and raw[s_end - 2 : s_end] == b"\r\n":
                    s_end -= 2
                elif s_end >= s_start + 1 and raw[s_end - 1] in (0x0A, 0x0D):
                    s_end -= 1
            return obj_num, dict_bytes, raw[s_start:s_end]
        return obj_num, dict_bytes, None

    eo = raw.find(b"endobj", body_pos, min(n, body_pos + 65536))
    if eo == -1:
        return obj_num, raw[body_pos : min(n, body_pos + 4096)], None
    return obj_num, raw[body_pos:eo].strip(), None


def _decode_stream_bytes(
    dict_bytes: bytes,
    stream_raw: bytes,
    max_bytes: int,
) -> Tuple[bytes | None, str | None]:
    """Decode an uncompressed or FlateDecode (+ DecodeParms Predictor) stream with strict byte cap."""
    filt_single = _dict_name(dict_bytes, b"/Filter")
    # Also detect /Filter [/FlateDecode]
    if filt_single is None and b"/Filter" in dict_bytes:
        m_arr = re.search(rb"/Filter\s*\[([^\]]*)\]", dict_bytes, re.DOTALL)
        if m_arr:
            names = re.findall(rb"/([A-Za-z0-9_]+)", m_arr.group(1))
            if len(names) == 1:
                filt_single = names[0]
            elif len(names) > 1:
                return None, "UNSUPPORTED_MULTI_FILTER"
    if filt_single is None:
        if len(stream_raw) > max_bytes:
            return None, "STREAM_LIMIT_EXCEEDED"
        return stream_raw, None
    if filt_single not in (b"FlateDecode", b"Fl"):
        return None, f"UNSUPPORTED_FILTER:{filt_single.decode('ascii', errors='replace')}"

    dec, err = _bounded_flate_decompress(stream_raw, max_bytes)
    if err is not None or dec is None:
        return None, err

    # Apply /DecodeParms << /Predictor ... >> ONLY when << directly follows /DecodeParms (TB-09)
    dp_dict = _extract_subdict_for_key(dict_bytes, b"/DecodeParms")
    if dp_dict is not None:
        pred = _dict_int(dp_dict, b"/Predictor") or 1
        if pred > 1:
            cols = _dict_int(dp_dict, b"/Columns") or 1
            colors = _dict_int(dp_dict, b"/Colors") or 1
            bpc = _dict_int(dp_dict, b"/BitsPerComponent") or 8
            unfiltered = _apply_pdf_predictor(dec, pred, cols, colors, bpc)
            if unfiltered is None:
                return None, "PREDICTOR_DECODE_ERROR"
            dec = unfiltered
    return dec, None


def _parse_xref_section(
    raw: bytes,
    xref_offset: int,
) -> Dict[str, Any]:
    """
    Parse one xref table OR xref stream at `xref_offset`.
    Returns {kind, entries: {obj_num: (entry_type, field2, field3)}, trailer_dict, prev, xrefstm, error}.
    """
    n = len(raw)
    out: Dict[str, Any] = {
        "kind": "unknown",
        "offset": xref_offset,
        "entries": {},
        "trailer_dict": None,
        "prev": None,
        "xrefstm": None,
        "error": None,
    }
    if xref_offset < 0 or xref_offset >= n:
        out["error"] = "XREF_OFFSET_OUT_OF_RANGE"
        return out

    p = xref_offset
    while p < n and raw[p] in _WS:
        p += 1

    # Case 1: Classic ASCII xref table
    if raw[p : p + 4] == b"xref" and (p + 4 < n and raw[p + 4] in _WS):
        out["kind"] = "table"
        cur = p + 4
        entries: Dict[int, Tuple[int, int, int]] = {}
        while cur < n:
            while cur < n and raw[cur] in _WS:
                cur += 1
            if raw[cur : cur + 7] == b"trailer":
                tdict, _ = _extract_balanced_dict(raw, cur + 7)
                out["trailer_dict"] = tdict
                if tdict is not None:
                    out["prev"] = _dict_int(tdict, b"/Prev")
                    out["xrefstm"] = _dict_int(tdict, b"/XRefStm")
                break
            nl = raw.find(b"\n", cur)
            if nl == -1:
                break
            line = raw[cur:nl].strip()
            cur = nl + 1
            parts = line.split()
            if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
                break
            first_obj = int(parts[0])
            count = int(parts[1])
            if count > MAX_XREF_ENTRIES_PER_REV:
                out["error"] = "XREF_ENTRY_CAP_EXCEEDED"
                break
            for i in range(count):
                if cur + 20 > n:
                    break
                # Parse standard 20-byte xref entry (tolerate slight whitespace variance)
                el_nl = raw.find(b"\n", cur, min(n, cur + 32))
                if el_nl == -1:
                    eline = raw[cur : cur + 20]
                    cur += 20
                else:
                    eline = raw[cur:el_nl].strip()
                    cur = el_nl + 1
                ep = eline.split()
                if len(ep) >= 3 and ep[0].isdigit() and ep[1].isdigit():
                    etype = 1 if ep[2].startswith(b"n") else 0
                    entries[first_obj + i] = (etype, int(ep[0]), int(ep[1]))
                    if len(entries) >= MAX_XREF_ENTRIES_PER_REV:
                        out["error"] = "XREF_ENTRY_CAP_EXCEEDED"
                        break
        out["entries"] = entries
        return out

    # Case 2: Cross-Reference Stream (/Type /XRef)
    obj_num, dict_bytes, stream_raw = _read_indirect_object_at(raw, p)
    if dict_bytes is None or stream_raw is None or _dict_name(dict_bytes, b"/Type") != b"XRef":
        out["error"] = "UNPARSEABLE_XREF_SECTION"
        return out

    out["kind"] = "stream"
    out["trailer_dict"] = dict_bytes
    out["prev"] = _dict_int(dict_bytes, b"/Prev")
    w_arr = _dict_int_array(dict_bytes, b"/W")
    if not w_arr or len(w_arr) != 3 or any(w < 0 or w > 8 for w in w_arr) or sum(w_arr) == 0:
        out["error"] = "INVALID_XREF_STREAM_W"
        return out
    w0, w1, w2 = w_arr
    rec_len = w0 + w1 + w2

    size_val = _dict_int(dict_bytes, b"/Size") or 0
    index_arr = _dict_int_array(dict_bytes, b"/Index")
    if not index_arr:
        index_arr = [0, size_val]
    if len(index_arr) % 2 != 0:
        out["error"] = "INVALID_XREF_STREAM_INDEX"
        return out

    dec, derr = _decode_stream_bytes(dict_bytes, stream_raw, MAX_OBJSTM_DECOMPRESSED_BYTES)
    if derr is not None or dec is None:
        out["error"] = derr or "XREF_STREAM_DECODE_FAILED"
        return out

    entries = {}
    pos = 0
    dec_len = len(dec)
    for pair_i in range(0, len(index_arr), 2):
        start_obj = index_arr[pair_i]
        cnt = index_arr[pair_i + 1]
        for j in range(cnt):
            if len(entries) >= MAX_XREF_ENTRIES_PER_REV:
                out["error"] = "XREF_ENTRY_CAP_EXCEEDED"
                break
            if pos + rec_len > dec_len:
                out["error"] = "XREF_STREAM_TRUNCATED"
                break
            f0 = int.from_bytes(dec[pos : pos + w0], "big") if w0 > 0 else 1
            f1 = int.from_bytes(dec[pos + w0 : pos + w0 + w1], "big") if w1 > 0 else 0
            f2 = int.from_bytes(dec[pos + w0 + w1 : pos + rec_len], "big") if w2 > 0 else 0
            pos += rec_len
            entries[start_obj + j] = (f0, f1, f2)

    out["entries"] = entries
    return out


class _PdfObjectResolver:
    """Resolve PDF objects strictly via a revision's XRef map (Type-1 direct + Type-2 /ObjStm)."""

    def __init__(self, raw: bytes, xref_map: Dict[int, Tuple[int, int, int]]) -> None:
        self.raw = raw
        self.xref_map = xref_map
        self._objstm_cache: Dict[int, Tuple[Dict[int, bytes], str | None]] = {}
        self.objstm_errors: List[str] = []
        self.objstm_objects_resolved: int = 0

    def _load_objstm(self, objstm_num: int, depth: int = 0) -> Dict[int, bytes]:
        if objstm_num in self._objstm_cache:
            return self._objstm_cache[objstm_num][0]
        if depth >= MAX_OBJSTM_EXTENDS_DEPTH:
            self.objstm_errors.append(f"ObjStm /Extends cycle or depth exceeded at object {objstm_num}")
            self._objstm_cache[objstm_num] = ({}, "EXTENDS_DEPTH")
            return {}

        entry = self.xref_map.get(objstm_num)
        if not entry or entry[0] != 1:
            self._objstm_cache[objstm_num] = ({}, "MISSING_OBJSTM")
            return {}
        _onum, dict_bytes, stream_raw = _read_indirect_object_at(self.raw, entry[1])
        if dict_bytes is None or stream_raw is None or _dict_name(dict_bytes, b"/Type") != b"ObjStm":
            self._objstm_cache[objstm_num] = ({}, "INVALID_OBJSTM")
            return {}

        n_objs = _dict_int(dict_bytes, b"/N")
        first_off = _dict_int(dict_bytes, b"/First")
        if n_objs is None or first_off is None or n_objs < 0 or first_off < 0:
            self._objstm_cache[objstm_num] = ({}, "INVALID_OBJSTM_HEADER")
            return {}

        dec, derr = _decode_stream_bytes(dict_bytes, stream_raw, MAX_OBJSTM_DECOMPRESSED_BYTES)
        if derr is not None or dec is None:
            self.objstm_errors.append(f"ObjStm {objstm_num} decode error: {derr}")
            self._objstm_cache[objstm_num] = ({}, derr)
            return {}

        if first_off > len(dec):
            self.objstm_errors.append(f"ObjStm {objstm_num} /First exceeds decoded stream length")
            self._objstm_cache[objstm_num] = ({}, "FIRST_OUT_OF_RANGE")
            return {}

        # Merge inherited /Extends parent first so child overrides parent cleanly
        merged: Dict[int, bytes] = {}
        extends_ref = _dict_ref(dict_bytes, b"/Extends")
        if extends_ref is not None and extends_ref != objstm_num:
            merged.update(self._load_objstm(extends_ref, depth + 1))

        hdr_ints = [int(x) for x in _INT_RE.findall(dec[:first_off])]
        pairs: List[Tuple[int, int]] = []
        for idx in range(0, min(len(hdr_ints) - 1, n_objs * 2), 2):
            pairs.append((hdr_ints[idx], hdr_ints[idx + 1]))

        for idx, (o_num, rel_off) in enumerate(pairs):
            if rel_off < 0:
                self.objstm_errors.append(f"ObjStm {objstm_num} negative relative offset {rel_off} for object {o_num}")
                continue
            abs_start = first_off + rel_off
            if idx + 1 < len(pairs):
                abs_end = first_off + pairs[idx + 1][1]
            else:
                abs_end = len(dec)
            if first_off <= abs_start <= abs_end <= len(dec):
                merged[o_num] = dec[abs_start:abs_end].strip()
            else:
                self.objstm_errors.append(f"ObjStm {objstm_num} out-of-bounds slice for object {o_num}")

        self._objstm_cache[objstm_num] = (merged, None)
        return merged

    def resolve(self, obj_num: int) -> Tuple[bytes | None, bytes | None, str]:
        """
        Return (body_or_dict_bytes, stream_raw_or_None, storage_kind).
        storage_kind is 'type1_direct' | 'type2_objstm' | 'missing'.
        """
        entry = self.xref_map.get(obj_num)
        if not entry:
            return None, None, "missing"
        etype, f1, _f2 = entry
        if etype == 1:
            _onum, body, sraw = _read_indirect_object_at(self.raw, f1)
            return body, sraw, "type1_direct"
        if etype == 2:
            objs = self._load_objstm(f1)
            body = objs.get(obj_num)
            if body is not None:
                self.objstm_objects_resolved += 1
                return body, None, "type2_objstm"
            return None, None, "missing"
        return None, None, "missing"


def _classify_object_role(
    body: bytes | None,
    has_stream: bool,
    resolver: _PdfObjectResolver | None = None,
) -> str:
    """Categorize a PDF object into a deterministic structural role."""
    if body is None:
        return "UNKNOWN"
    otype = _dict_name(body, b"/Type")
    osubtype = _dict_name(body, b"/Subtype")
    oft = _dict_name(body, b"/FT")

    if otype == b"Sig" or (b"/ByteRange" in body and b"/Contents" in body and (b"/SubFilter" in body or otype == b"Sig")):
        return "SIGNATURE"
    if otype == b"DSS" or any(k in body for k in (b"/VRI", b"/Certs", b"/OCSPs", b"/CRLs")):
        return "SIGNATURE_DSS"
    if otype == b"Annot" or osubtype == b"Widget":
        # Strictly require /FT /Sig (direct or inherited /Parent) or /V referencing a resolved /Sig dict (R2-TB-02)
        if oft == b"Sig":
            return "SIGNATURE_WIDGET"
        if oft is None and osubtype == b"Widget" and resolver is not None:
            v_ref = _dict_ref(body, b"/V")
            if v_ref is not None:
                v_body, v_sraw, _ = resolver.resolve(v_ref)
                if _classify_object_role(v_body, v_sraw is not None) == "SIGNATURE":
                    return "SIGNATURE_WIDGET"
            p_ref = _dict_ref(body, b"/Parent")
            if p_ref is not None:
                p_body, _, _ = resolver.resolve(p_ref)
                if p_body is not None and _dict_name(p_body, b"/FT") == b"Sig":
                    return "SIGNATURE_WIDGET"
        return "ANNOTATION"
    if otype == b"Font" or otype == b"FontDescriptor" or b"/BaseFont" in body or b"/ToUnicode" in body:
        return "FONT"
    if otype == b"Page":
        return "PAGE"
    if otype == b"Pages":
        return "PAGES"
    if otype == b"Catalog":
        return "CATALOG"
    if otype == b"Metadata" or osubtype == b"XML":
        return "METADATA"
    if otype == b"XRef":
        return "XREF_STREAM"
    if otype == b"ObjStm":
        return "OBJSTM"
    # ISO 32000-1 Table 89/95 make /Type /XObject optional on Image/Form XObjects (R2-TB-05)
    if otype == b"XObject" or (has_stream and osubtype in (b"Image", b"Form")):
        if osubtype == b"Form":
            return "FORM_XOBJECT"
        return "IMAGE_XOBJECT"
    if b"/Linearized" in body:
        return "LINEARIZATION_DICT"
    if any(k in body for k in (b"/Producer", b"/Creator", b"/ModDate", b"/CreationDate")) and not has_stream:
        return "INFO"
    if b"/Fields" in body and b"/SigFlags" in body:
        return "ACROFORM_SIG"
    if has_stream:
        return "STREAM_DATA"
    return "OTHER"


def _parse_tounicode_cmap(cmap_bytes: bytes) -> Dict[int, str]:
    """Parse ISO 32000-1 /ToUnicode CMap beginbfchar and beginbfrange mappings."""
    mapping: Dict[int, str] = {}

    def _decode_utf16be_hex(hx: bytes) -> str:
        clean = re.sub(rb"\s+", b"", hx)
        if len(clean) % 2 == 1:
            clean = b"0" + clean
        try:
            raw_b = bytes.fromhex(clean.decode("ascii"))
        except ValueError:
            return ""
        if len(raw_b) >= 2 and len(raw_b) % 2 == 0:
            return raw_b.decode("utf-16be", errors="replace")
        return raw_b.decode("latin-1", errors="replace")

    for blk in _BFCHAR_BLOCK_RE.findall(cmap_bytes):
        tokens = _HEX_TOKEN_RE.findall(blk)
        for i in range(0, len(tokens) - 1, 2):
            src_hex = re.sub(rb"\s+", b"", tokens[i])
            try:
                code = int(src_hex, 16)
            except ValueError:
                continue
            mapping[code] = _decode_utf16be_hex(tokens[i + 1])

    bfrange_tok_re = re.compile(rb"<([0-9A-Fa-f\s]+)>|\[([^\]]*)\]", re.DOTALL)
    for blk in _BFRANGE_BLOCK_RE.findall(cmap_bytes):
        toks = list(bfrange_tok_re.finditer(blk))
        ti = 0
        while ti + 2 < len(toks):
            m_lo, m_hi, m_dst = toks[ti], toks[ti + 1], toks[ti + 2]
            ti += 3
            if m_lo.group(1) is None or m_hi.group(1) is None:
                continue
            try:
                lo = int(re.sub(rb"\s+", b"", m_lo.group(1)), 16)
                hi = int(re.sub(rb"\s+", b"", m_hi.group(1)), 16)
            except ValueError:
                continue
            if m_dst.group(2) is not None:
                # ISO 32000-1 §9.10.3 array form: <lo> <hi> [<dst0> <dst1> ...]
                arr_hexes = _HEX_TOKEN_RE.findall(m_dst.group(2))
                span = min(hi - lo + 1, len(arr_hexes), 256)
                for step in range(max(0, span)):
                    mapping[lo + step] = _decode_utf16be_hex(arr_hexes[step])
            elif m_dst.group(1) is not None:
                try:
                    dst_start = int(re.sub(rb"\s+", b"", m_dst.group(1)), 16)
                except ValueError:
                    continue
                span = min(hi - lo + 1, 256)
                for step in range(max(0, span)):
                    val_int = dst_start + step
                    byte_len = max(2, (val_int.bit_length() + 7) // 8)
                    if byte_len % 2 == 1:
                        byte_len += 1
                    try:
                        mapping[lo + step] = val_int.to_bytes(byte_len, "big").decode("utf-16be", errors="replace")
                    except OverflowError:
                        break
    return mapping


_TF_OR_TEXT_RE = re.compile(
    rb"/([A-Za-z0-9_.\-+]+)\s+-?(?:\d+(?:\.\d+)?|\.\d+)\s+Tf\b"
    rb"|\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj"
    rb"|<([0-9A-Fa-f\s]+)>\s*Tj"
    rb"|\[(.*?)\]\s*TJ",
    re.DOTALL,
)


def _extract_rendered_char_codes_by_font(content_bytes: bytes) -> Dict[bytes, set[int]]:
    """Track active /FontName via Tf operators and map rendered single-byte codes per font (TB-07)."""
    by_font: Dict[bytes, set[int]] = {}
    cur_font: bytes = b"__UNSCOPED__"
    for m in _TF_OR_TEXT_RE.finditer(content_bytes):
        fname, lit, hx, arr = m.group(1), m.group(2), m.group(3), m.group(4)
        if fname is not None:
            cur_font = fname
            continue
        bucket = by_font.setdefault(cur_font, set())
        if lit is not None:
            i = 0
            while i < len(lit):
                if lit[i] == 0x5C and i + 1 < len(lit):
                    i += 2
                    continue
                bucket.add(lit[i])
                i += 1
        elif hx is not None:
            clean = re.sub(rb"\s+", b"", hx)
            for i in range(0, len(clean) - 1, 2):
                try:
                    bucket.add(int(clean[i : i + 2], 16))
                except ValueError:
                    pass
        elif arr is not None:
            for lm in re.finditer(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr):
                for b in lm.group(1):
                    bucket.add(b)
    return by_font


def _extract_page_font_resource_map(page_body: bytes, resolver: _PdfObjectResolver) -> Dict[bytes, int]:
    """Map /FontName -> font_obj_num from a /Page's inline or indirect /Resources dictionary."""
    res_dict = _extract_subdict_for_key(page_body, b"/Resources")
    if res_dict is None:
        res_ref = _dict_ref(page_body, b"/Resources")
        if res_ref is not None:
            res_dict, _, _ = resolver.resolve(res_ref)
    if res_dict is None:
        return {}
    font_dict = _extract_subdict_for_key(res_dict, b"/Font")
    if font_dict is None:
        font_ref = _dict_ref(res_dict, b"/Font")
        if font_ref is not None:
            font_dict, _, _ = resolver.resolve(font_ref)
    if font_dict is None:
        return {}
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(rb"/([A-Za-z0-9_.\-+]+)\s+(\d+)\s+\d+\s+R\b", font_dict)
    }


_RESOURCE_SUBDICT_KEYS = (
    b"/Font",
    b"/XObject",
    b"/ExtGState",
    b"/ColorSpace",
    b"/Pattern",
    b"/Shading",
    b"/Properties",
)


def _collect_page_resource_closure(
    page_body: bytes,
    resolver: _PdfObjectResolver,
) -> Tuple[set[int], set[int]]:
    """
    Collect (resource_dict_objs, referenced_target_objs) for a /Page's /Resources,
    recursively expanding indirect /Resources and indirect /Font / /XObject sub-dicts (R2-TB-02, R2-TB-04).
    """
    res_dict_objs: set[int] = set()
    ref_targets: set[int] = set()
    res_dict = _extract_subdict_for_key(page_body, b"/Resources")
    if res_dict is None:
        rr = _dict_ref(page_body, b"/Resources")
        if rr is not None:
            res_dict_objs.add(rr)
            ref_targets.add(rr)
            res_dict, _, _ = resolver.resolve(rr)
    if res_dict is None:
        return res_dict_objs, ref_targets

    for rm in _REF_RE.finditer(res_dict):
        ref_targets.add(int(rm.group(1)))

    for skey in _RESOURCE_SUBDICT_KEYS:
        sub_inline = _extract_subdict_for_key(res_dict, skey)
        if sub_inline is not None:
            for rm in _REF_RE.finditer(sub_inline):
                ref_targets.add(int(rm.group(1)))
        else:
            sref = _dict_ref(res_dict, skey)
            if sref is not None:
                res_dict_objs.add(sref)
                ref_targets.add(sref)
                sub_body, _, _ = resolver.resolve(sref)
                if sub_body is not None:
                    for rm in _REF_RE.finditer(sub_body):
                        ref_targets.add(int(rm.group(1)))
    return res_dict_objs, ref_targets


def _extract_resources_signature(
    page_body: bytes | None,
    resolver: _PdfObjectResolver | None = None,
) -> bytes:
    """Return normalized bytes representing a /Page's resolved /Resources & sub-dicts (R2-TB-04)."""
    if page_body is None:
        return b""
    res_dict = _extract_subdict_for_key(page_body, b"/Resources")
    if res_dict is None:
        ref = _dict_ref(page_body, b"/Resources")
        if ref is None:
            return b""
        if resolver is None:
            return f"REF:{ref}".encode("ascii")
        res_dict, _, _ = resolver.resolve(ref)
        if res_dict is None:
            return f"REF:{ref}".encode("ascii")

    parts = [re.sub(rb"\s+", b" ", res_dict).strip()]
    if resolver is not None:
        for skey in _RESOURCE_SUBDICT_KEYS:
            if _extract_subdict_for_key(res_dict, skey) is None:
                sref = _dict_ref(res_dict, skey)
                if sref is not None:
                    sb, _, _ = resolver.resolve(sref)
                    if sb is not None:
                        parts.append(skey + b"=" + re.sub(rb"\s+", b" ", sb).strip())
    return b"|".join(parts)


def _collect_signature_ap_exempt_objects(
    rev_entries: Dict[int, Tuple[int, int, int]],
    resolver: _PdfObjectResolver,
    page_referenced_objs: set[int],
    prev_map: Dict[int, Tuple[int, int, int]],
) -> set[int]:
    """
    Collect brand-new Form XObjects (and their private /Resources fonts) referenced exclusively
    by genuine /FT /Sig signature widget /AP appearance dictionaries (TB-04 / R2-TB-02).
    Pre-existing objects present in prev_map are NEVER exempted.
    """
    exempt: set[int] = set()
    ap_queue: List[int] = []
    for onum, tup in rev_entries.items():
        if onum == 0 or tup[0] == 0:
            continue
        body, sraw, _ = resolver.resolve(onum)
        if _classify_object_role(body, sraw is not None, resolver=resolver) == "SIGNATURE_WIDGET" and body is not None:
            ap_dict = _extract_subdict_for_key(body, b"/AP")
            if ap_dict is None:
                ap_ref = _dict_ref(body, b"/AP")
                if ap_ref is not None:
                    ap_dict, _, _ = resolver.resolve(ap_ref)
            if ap_dict is not None:
                for m in _REF_RE.finditer(ap_dict):
                    ap_queue.append(int(m.group(1)))

    visited_ap: set[int] = set()
    while ap_queue:
        target = ap_queue.pop()
        if target in visited_ap or target in page_referenced_objs:
            continue
        # Never exempt an object that already existed in an earlier revision (R2-TB-02)
        if target in prev_map and prev_map[target][0] != 0:
            continue
        visited_ap.add(target)
        tbody, tsraw, _ = resolver.resolve(target)
        trole = _classify_object_role(tbody, tsraw is not None, resolver=resolver)
        if trole in ("FORM_XOBJECT", "FONT", "IMAGE_XOBJECT"):
            exempt.add(target)
            if tbody is not None and trole == "FORM_XOBJECT":
                _res_objs, sub_refs = _collect_page_resource_closure(tbody, resolver)
                for sr in sub_refs:
                    ap_queue.append(sr)
    return exempt


def analyze_pdf_deep_structure(
    raw: bytes,
    startxref_offsets: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Perform deep ISO 32000-1 XRef (including /Prev chains & Annex F linearization),
    /ObjStm, encryption, revision classification, and per-font/ToUnicode forensics.
    """
    is_linearized = b"/Linearized" in raw[:1024]

    # Collect unique valid xref offsets in chronological file order, ignoring Annex F `startxref 0` placeholders (TB-06)
    ordered_xref_offsets: List[int] = []
    seen_xoff: set[int] = set()
    for item in startxref_offsets[:MAX_REVISIONS_DEEP]:
        xoff = item.get("declared_xref_offset") if "declared_xref_offset" in item else item.get("xref_offset")
        if not isinstance(xoff, int) or xoff < 0 or xoff >= len(raw):
            continue
        if xoff == 0 and raw[:5] == b"%PDF-":
            continue  # ISO 32000-1 Annex F linearized first-page trailer placeholder
        if xoff not in seen_xoff:
            seen_xoff.add(xoff)
            ordered_xref_offsets.append(xoff)

    # Parse each revision's XRef section AND traverse its /Prev chain for complete effective XRef (TB-06)
    parsed_revs: List[Dict[str, Any]] = []
    cumulative_xref: Dict[int, Tuple[int, int, int]] = {}
    is_encrypted = False
    encrypt_details: Dict[str, Any] | None = None
    has_hybrid_xrefstm = False
    type2_objstm_entry_count = 0
    xref_section_cache: Dict[int, Dict[str, Any]] = {}

    def _get_xref_sec(offset: int) -> Dict[str, Any]:
        if offset not in xref_section_cache:
            xref_section_cache[offset] = _parse_xref_section(raw, offset)
        return xref_section_cache[offset]

    for rev_idx, xoff in enumerate(ordered_xref_offsets, start=1):
        sec = _get_xref_sec(xoff)
        rev_entries: Dict[int, Tuple[int, int, int]] = dict(sec["entries"])
        tdict = sec.get("trailer_dict")

        # Handle ISO 32000-1 §7.5.8.4 hybrid /XRefStm companion stream
        if isinstance(sec.get("xrefstm"), int) and sec["xrefstm"] != xoff:
            has_hybrid_xrefstm = True
            stm_sec = _get_xref_sec(sec["xrefstm"])
            for onum, tup in stm_sec["entries"].items():
                rev_entries.setdefault(onum, tup)

        # Follow /Prev chain (oldest -> newest) so Annex F main-body XRef sections are always resolved (TB-06)
        chain_sections: List[Dict[str, Any]] = [sec]
        prev_off = sec.get("prev")
        visited_prev: set[int] = {xoff}
        while isinstance(prev_off, int) and 0 < prev_off < len(raw) and prev_off not in visited_prev and len(chain_sections) < MAX_REVISIONS_DEEP:
            visited_prev.add(prev_off)
            psec = _get_xref_sec(prev_off)
            chain_sections.append(psec)
            prev_off = psec.get("prev")

        effective_rev_xref: Dict[int, Tuple[int, int, int]] = dict(cumulative_xref)
        for csec in reversed(chain_sections):
            effective_rev_xref.update(csec["entries"])
            if isinstance(csec.get("xrefstm"), int):
                has_hybrid_xrefstm = True
                cstm = _get_xref_sec(csec["xrefstm"])
                for onum, tup in cstm["entries"].items():
                    effective_rev_xref.setdefault(onum, tup)
        effective_rev_xref.update(rev_entries)

        # Check /Encrypt on this revision's trailer or any chained trailer
        for csec in chain_sections:
            ctd = csec.get("trailer_dict")
            if ctd is not None and b"/Encrypt" in ctd:
                is_encrypted = True
                enc_ref = _dict_ref(ctd, b"/Encrypt")
                enc_body = ctd
                if enc_ref is not None and enc_ref in effective_rev_xref and effective_rev_xref[enc_ref][0] == 1:
                    _, eb, _ = _read_indirect_object_at(raw, effective_rev_xref[enc_ref][1])
                    if eb is not None:
                        enc_body = eb
                encrypt_details = {
                    "encrypt_object_ref": enc_ref,
                    "filter": (_dict_name(enc_body, b"/Filter") or b"Standard").decode("ascii", errors="replace"),
                    "v": _dict_int(enc_body, b"/V"),
                    "r": _dict_int(enc_body, b"/R"),
                    "has_aes_marker": any(k in enc_body for k in (b"/AESV2", b"/AESV3")),
                }
                break

        prev_cumulative = dict(cumulative_xref)
        cumulative_xref = dict(effective_rev_xref)
        parsed_revs.append(
            {
                "revision_index": rev_idx,
                "xref_offset": xoff,
                "xref_kind": sec["kind"],
                "has_hybrid_xrefstm": isinstance(sec.get("xrefstm"), int),
                "followed_prev_chain": len(chain_sections) > 1,
                "new_or_updated_entries": rev_entries,
                "prev_cumulative": prev_cumulative,
                "cumulative_xref": dict(cumulative_xref),
                "trailer_dict": tdict,
                "xref_error": sec["error"],
            }
        )

    type2_objstm_entry_count = sum(1 for tup in cumulative_xref.values() if tup[0] == 2)
    encryption_status = "ENCRYPTED_UNSUPPORTED" if is_encrypted else "UNENCRYPTED"

    # Resolve objects in final revision & classify every incremental revision (rev >= 2)
    revision_summaries: List[Dict[str, Any]] = []
    final_resolver = _PdfObjectResolver(raw, cumulative_xref) if cumulative_xref else None
    all_content_refs_by_rev: List[set[int]] = []
    all_page_res_dict_objs_by_rev: List[set[int]] = []
    all_page_ref_objs_by_rev: List[set[int]] = []
    rev_had_catalog: List[bool] = []
    font_objs_first_seen_rev: Dict[int, int] = {}
    font_subsets_first_seen_rev: Dict[str, int] = {}
    sig_exempt_font_subsets: set[str] = set()

    for rinfo in parsed_revs:
        r_idx = rinfo["revision_index"]
        resolver = _PdfObjectResolver(raw, rinfo["cumulative_xref"])
        rev_entries = rinfo["new_or_updated_entries"]
        prev_map = rinfo["prev_cumulative"]

        # Track referenced page /Contents streams & recursive /Page /Resources closures (R2-TB-02, R2-TB-04)
        content_refs: set[int] = set()
        page_referenced_objs: set[int] = set()
        page_resource_dict_objs: set[int] = set()
        has_catalog_in_rev = False
        for onum in rinfo["cumulative_xref"]:
            if onum == 0:
                continue
            b_obj, _sraw, _sk = resolver.resolve(onum)
            if b_obj is None:
                continue
            otype_b = _dict_name(b_obj, b"/Type")
            if otype_b == b"Catalog":
                has_catalog_in_rev = True
            elif otype_b == b"Page":
                c_refs = _dict_refs_all(b_obj, b"/Contents")
                content_refs.update(c_refs)
                page_referenced_objs.update(c_refs)
                r_dicts, r_targets = _collect_page_resource_closure(b_obj, resolver)
                page_resource_dict_objs.update(r_dicts)
                page_referenced_objs.update(r_targets)
        all_content_refs_by_rev.append(content_refs)
        all_page_res_dict_objs_by_rev.append(page_resource_dict_objs)
        all_page_ref_objs_by_rev.append(page_referenced_objs)
        rev_had_catalog.append(has_catalog_in_rev)

        # Compute truly changed or newly added entries (TB-04: ignore repeated identical offset entries!)
        actually_changed_entries: Dict[int, Tuple[int, int, int]] = {}
        for onum, tup in rev_entries.items():
            if onum == 0 or tup[0] == 0:
                continue
            if prev_map.get(onum) == tup:
                continue
            actually_changed_entries[onum] = tup

        prev_resolver = _PdfObjectResolver(raw, prev_map) if r_idx >= 2 else None

        # Detect compressed Type-2 objects mutated inside a rewritten /ObjStm even when their XRef tuple didn't change (R2-TB-02)
        if r_idx >= 2 and prev_resolver is not None:
            changed_objstm_nums: set[int] = set()
            for onum in actually_changed_entries:
                b_obj, s_raw, _ = resolver.resolve(onum)
                if _classify_object_role(b_obj, s_raw is not None, resolver=resolver) == "OBJSTM":
                    changed_objstm_nums.add(onum)
            if changed_objstm_nums:
                for onum, tup in rinfo["cumulative_xref"].items():
                    if tup[0] == 2 and onum not in actually_changed_entries:
                        new_b, _, _ = resolver.resolve(onum)
                        old_b, _, _ = prev_resolver.resolve(onum)
                        if new_b != old_b:
                            actually_changed_entries[onum] = tup

        # Identify visible PAdES signature /AP appearance Form XObjects & private fonts (TB-04 / R2-TB-02)
        combined_page_refs = (
            page_referenced_objs | all_page_ref_objs_by_rev[r_idx - 2] if r_idx >= 2 else page_referenced_objs
        )
        sig_ap_exempt = (
            _collect_signature_ap_exempt_objects(actually_changed_entries, resolver, combined_page_refs, prev_map)
            if r_idx >= 2
            else set()
        )

        # Record font subset first-seen revision (excluding signature /AP private fonts)
        for onum, tup in (rinfo["cumulative_xref"] if r_idx == 1 else actually_changed_entries).items():
            if onum == 0 or tup[0] == 0:
                continue
            b_obj, _sraw, _sk = resolver.resolve(onum)
            if b_obj is None:
                continue
            if _classify_object_role(b_obj, _sraw is not None, resolver=resolver) == "FONT":
                font_objs_first_seen_rev.setdefault(onum, r_idx)
                for fm in _SUBSET_FONT_RE.finditer(b_obj):
                    sub_name = f"{fm.group(1).decode('ascii')}+{fm.group(2).decode('ascii', errors='replace')}"
                    if onum in sig_ap_exempt:
                        sig_exempt_font_subsets.add(sub_name)
                    else:
                        font_subsets_first_seen_rev.setdefault(sub_name, r_idx)

        if r_idx == 1:
            revision_summaries.append(
                {
                    "revision_index": 1,
                    "xref_offset": rinfo["xref_offset"],
                    "xref_kind": rinfo["xref_kind"],
                    "xref_error": rinfo["xref_error"],
                    "classification": "INITIAL_REVISION",
                    "changed_object_count": len(rinfo["cumulative_xref"]),
                    "changed_roles": [],
                    "mutated_content_objects": [],
                }
            )
            continue

        # Linearized PDF second XRef: ONLY exempt initial linearization pair (not incremental Rev 2 after Annex F /Prev!) (R2-TB-02)
        overlapping_modified = {
            k for k in actually_changed_entries if k in prev_map and prev_map[k][0] != 0
        }
        prev_rinfo = parsed_revs[r_idx - 2]
        is_initial_lin_pair = (
            r_idx == 2
            and is_linearized
            and len(overlapping_modified) == 0
            and (
                len(actually_changed_entries) == 0
                or (not prev_rinfo["followed_prev_chain"] and not rev_had_catalog[0])
            )
        )
        if is_initial_lin_pair:
            revision_summaries.append(
                {
                    "revision_index": r_idx,
                    "xref_offset": rinfo["xref_offset"],
                    "xref_kind": rinfo["xref_kind"],
                    "xref_error": rinfo["xref_error"],
                    "classification": "LINEARIZATION_HEADER",
                    "changed_object_count": len(actually_changed_entries),
                    "changed_roles": ["LINEARIZATION_MAIN_XREF"],
                    "mutated_content_objects": [],
                }
            )
            continue

        if is_encrypted:
            revision_summaries.append(
                {
                    "revision_index": r_idx,
                    "xref_offset": rinfo["xref_offset"],
                    "xref_kind": rinfo["xref_kind"],
                    "xref_error": rinfo["xref_error"],
                    "classification": "ENCRYPTED_UNSUPPORTED",
                    "changed_object_count": len(actually_changed_entries),
                    "changed_roles": [],
                    "mutated_content_objects": [],
                }
            )
            continue

        if prev_resolver is None:
            prev_resolver = _PdfObjectResolver(raw, prev_map)
        prev_content_refs = all_content_refs_by_rev[r_idx - 2] if r_idx >= 2 else set()
        prev_page_res_dict_objs = all_page_res_dict_objs_by_rev[r_idx - 2] if r_idx >= 2 else set()
        changed_roles: set[str] = set()
        mutated_content_objs: List[int] = []
        has_sig_activity = False
        has_content_or_glyph_mutation = False

        for onum in actually_changed_entries:
            new_body, new_stream, _sk = resolver.resolve(onum)
            role = _classify_object_role(new_body, new_stream is not None, resolver=resolver)
            if role in ("XREF_STREAM", "OBJSTM"):
                continue
            changed_roles.add(role)

            if role in ("SIGNATURE", "SIGNATURE_WIDGET", "SIGNATURE_DSS", "ACROFORM_SIG"):
                has_sig_activity = True
                continue
            if onum in sig_ap_exempt:
                has_sig_activity = True
                continue
            if role in ("INFO", "METADATA"):
                continue
            if role == "ANNOTATION":
                # Non-signature annotation with an /AP appearance stream can visually cover/spoof content
                if new_body is not None and b"/AP" in new_body:
                    has_content_or_glyph_mutation = True
                    mutated_content_objs.append(onum)
                continue

            if role == "PAGE":
                # Compare BOTH /Contents AND resolved inline/indirect /Resources (TB-08 / R2-TB-04)
                old_body, _old_s, _osk = prev_resolver.resolve(onum)
                old_contents = _dict_refs_all(old_body, b"/Contents") if old_body else []
                new_contents = _dict_refs_all(new_body, b"/Contents") if new_body else []
                old_res_sig = _extract_resources_signature(old_body, prev_resolver)
                new_res_sig = _extract_resources_signature(new_body, resolver)
                if old_contents != new_contents or (old_res_sig != new_res_sig):
                    has_content_or_glyph_mutation = True
                    mutated_content_objs.append(onum)
                continue

            if role == "CATALOG":
                if new_body is not None and any(k in new_body for k in (b"/AcroForm", b"/DSS")):
                    has_sig_activity = True
                continue

            if role in ("FONT", "FORM_XOBJECT", "IMAGE_XOBJECT"):
                has_content_or_glyph_mutation = True
                mutated_content_objs.append(onum)
                continue

            if (
                onum in content_refs
                or onum in prev_content_refs
                or onum in page_resource_dict_objs
                or onum in prev_page_res_dict_objs
            ):
                has_content_or_glyph_mutation = True
                mutated_content_objs.append(onum)
                continue

            if role == "STREAM_DATA":
                dec_s, _ = _decode_stream_bytes(new_body or b"", new_stream or b"", MAX_CONTENT_DECOMPRESSED_BYTES)
                if dec_s is not None and (b"BT" in dec_s and (b"Tj" in dec_s or b"TJ" in dec_s)):
                    has_content_or_glyph_mutation = True
                    mutated_content_objs.append(onum)

        if has_content_or_glyph_mutation:
            rclass = "CONTENT_STREAM_OR_GLYPH_MUTATION"
        elif has_sig_activity:
            rclass = "SIGNATURE_ADDITION"
        else:
            rclass = "METADATA_OR_ANNOT_ONLY"

        revision_summaries.append(
            {
                "revision_index": r_idx,
                "xref_offset": rinfo["xref_offset"],
                "xref_kind": rinfo["xref_kind"],
                "xref_error": rinfo["xref_error"],
                "classification": rclass,
                "changed_object_count": len(actually_changed_entries),
                "changed_roles": sorted(changed_roles),
                "mutated_content_objects": sorted(set(mutated_content_objs)),
            }
        )

    # Determine overall revision_classification
    inc_classes = [r["classification"] for r in revision_summaries if r["revision_index"] >= 2]
    if is_encrypted:
        overall_class = "ENCRYPTED_UNSUPPORTED"
    elif not inc_classes:
        overall_class = "LINEARIZATION_ONLY" if is_linearized else "NONE_SINGLE_REVISION"
    elif "CONTENT_STREAM_OR_GLYPH_MUTATION" in inc_classes:
        overall_class = "CONTENT_STREAM_OR_GLYPH_MUTATION"
    elif "SIGNATURE_ADDITION" in inc_classes:
        overall_class = "SIGNATURE_ADDITION"
    elif all(c == "LINEARIZATION_HEADER" for c in inc_classes):
        overall_class = "LINEARIZATION_ONLY"
    else:
        overall_class = "METADATA_OR_ANNOT_ONLY"

    # Font & /ToUnicode CMap forensics (only when unencrypted)
    font_anomalies: List[Dict[str, Any]] = []
    incremental_injected_subsets: List[str] = []
    fonts_inspected = 0

    if not is_encrypted and final_resolver is not None:
        # Per-font rendered char-code tracking across active pages (TB-07: zero cross-font false positives!)
        rendered_codes_by_font_obj: Dict[int, set[int]] = {}
        for onum in sorted(cumulative_xref.keys()):
            if onum == 0:
                continue
            pbody, _psraw, _psk = final_resolver.resolve(onum)
            if pbody is None or _dict_name(pbody, b"/Type") != b"Page":
                continue
            page_font_map = _extract_page_font_resource_map(pbody, final_resolver)
            for c_obj in _dict_refs_all(pbody, b"/Contents"):
                cb, cs, _ = final_resolver.resolve(c_obj)
                if cb is not None and cs is not None:
                    dec_c, _ = _decode_stream_bytes(cb, cs, MAX_CONTENT_DECOMPRESSED_BYTES)
                    if dec_c is not None:
                        per_name = _extract_rendered_char_codes_by_font(dec_c)
                        for fname, codes in per_name.items():
                            f_onum = page_font_map.get(fname)
                            if f_onum is not None:
                                rendered_codes_by_font_obj.setdefault(f_onum, set()).update(codes)

        # 1. Incremental-only font subset injection (never flag signature /AP private fonts)
        has_real_inc_content = overall_class == "CONTENT_STREAM_OR_GLYPH_MUTATION"
        for sub_name, first_rev in sorted(font_subsets_first_seen_rev.items()):
            if sub_name in sig_exempt_font_subsets:
                continue
            if first_rev >= 2 and has_real_inc_content:
                rev_cls = next(
                    (r["classification"] for r in revision_summaries if r["revision_index"] == first_rev),
                    None,
                )
                if rev_cls == "CONTENT_STREAM_OR_GLYPH_MUTATION":
                    incremental_injected_subsets.append(sub_name)
                    font_anomalies.append(
                        {
                            "signal": "INCREMENTAL_FONT_SUBSET_INJECTION",
                            "revision_index": first_rev,
                            "font_subset": sub_name,
                            "reason": "New font subset injected in an incremental content-mutating revision",
                        }
                    )

        # 2. Inspect each Font object for /Widths inconsistency and /ToUnicode CMap conflicts
        for onum in sorted(cumulative_xref.keys()):
            if fonts_inspected >= MAX_FONT_INSPECTIONS:
                break
            body, _sraw, _sk = final_resolver.resolve(onum)
            if body is None or _dict_name(body, b"/Type") != b"Font":
                continue
            fonts_inspected += 1
            base_font = (_dict_name(body, b"/BaseFont") or b"UNKNOWN").decode("ascii", errors="replace")

            first_char = _dict_int(body, b"/FirstChar")
            last_char = _dict_int(body, b"/LastChar")
            widths = _dict_int_array(body, b"/Widths")
            if widths is None:
                w_ref = _dict_ref(body, b"/Widths")
                if w_ref is not None:
                    w_body, _, _ = final_resolver.resolve(w_ref)
                    if w_body is not None:
                        widths = [int(x) for x in _INT_RE.findall(w_body)]
            if first_char is not None and last_char is not None and widths is not None:
                expected_len = last_char - first_char + 1
                font_codes = rendered_codes_by_font_obj.get(onum, set())
                if expected_len > 0 and len(widths) != expected_len:
                    font_anomalies.append(
                        {
                            "signal": "GLYPH_OUTSIDE_WIDTHS_RANGE",
                            "font_object": onum,
                            "base_font": base_font,
                            "reason": f"/Widths length ({len(widths)}) mismatches /FirstChar..LastChar span ({expected_len})",
                        }
                    )
                elif expected_len > 0 and font_codes:
                    out_of_range = sorted(
                        c for c in font_codes if 0x20 <= c <= 0x7E and (c < first_char or c > last_char)
                    )
                    if out_of_range:
                        font_anomalies.append(
                            {
                                "signal": "GLYPH_OUTSIDE_WIDTHS_RANGE",
                                "font_object": onum,
                                "base_font": base_font,
                                "out_of_range_codes": out_of_range[:16],
                                "reason": "Rendered ASCII character codes fall outside Font /FirstChar../LastChar /Widths range",
                            }
                        )

            # 3. /ToUnicode CMap inspection
            tu_ref = _dict_ref(body, b"/ToUnicode")
            if tu_ref is not None:
                tu_body, tu_stream, _ = final_resolver.resolve(tu_ref)
                if tu_body is not None and tu_stream is not None:
                    tu_dec, _ = _decode_stream_bytes(tu_body, tu_stream, MAX_CONTENT_DECOMPRESSED_BYTES)
                    if tu_dec is not None:
                        cmap = _parse_tounicode_cmap(tu_dec)
                        # Check deceptive ASCII digit / currency spoofing (e.g., glyph 0x31 '1' mapped to '9')
                        spoofed_digits: List[Dict[str, Any]] = []
                        for code in range(0x30, 0x3A):
                            if code in cmap and cmap[code] and cmap[code] != chr(code):
                                if cmap[code].isdigit():
                                    spoofed_digits.append(
                                        {"code": f"0x{code:02x}", "expected": chr(code), "mapped_to": cmap[code]}
                                    )
                        if spoofed_digits:
                            font_anomalies.append(
                                {
                                    "signal": "TOUNICODE_CMAP_CONFLICT",
                                    "font_object": onum,
                                    "base_font": base_font,
                                    "conflicts": spoofed_digits[:16],
                                    "reason": "/ToUnicode CMap remaps ASCII digit character codes to mismatched Unicode digits",
                                }
                            )
                        # Also detect duplicate conflicting target mappings across multiple codes for digits
                        inv_digit_codes: Dict[str, List[int]] = {}
                        for code, target in cmap.items():
                            if len(target) == 1 and target.isdigit():
                                inv_digit_codes.setdefault(target, []).append(code)
                        dup_targets = {t: cs for t, cs in inv_digit_codes.items() if len(cs) > 1}
                        if dup_targets and not spoofed_digits:
                            font_anomalies.append(
                                {
                                    "signal": "TOUNICODE_CMAP_CONFLICT",
                                    "font_object": onum,
                                    "base_font": base_font,
                                    "duplicate_digit_targets": {k: v[:8] for k, v in dup_targets.items()},
                                    "reason": "Multiple distinct glyph codes map to identical Unicode digit in /ToUnicode CMap",
                                }
                            )

    objstm_resolved = final_resolver.objstm_objects_resolved if final_resolver is not None else 0
    objstm_errs = list(final_resolver.objstm_errors) if final_resolver is not None else []
    for rinfo in parsed_revs:
        if rinfo["xref_error"] is not None:
            objstm_errs.append(f"rev{rinfo['revision_index']}:{rinfo['xref_error']}")

    return {
        "encryption_status": encryption_status,
        "is_encrypted": is_encrypted,
        "encryption_details": encrypt_details,
        "is_linearized": is_linearized,
        "has_hybrid_xrefstm": has_hybrid_xrefstm,
        "objstm_analysis": {
            "type2_xref_entries": type2_objstm_entry_count,
            "objects_resolved_via_xref": objstm_resolved,
            "errors": objstm_errs,
        },
        "revision_classification": overall_class,
        "high_risk_content_tampering": (overall_class == "CONTENT_STREAM_OR_GLYPH_MUTATION"),
        "revision_analysis": revision_summaries,
        "font_forensics": {
            "fonts_inspected": fonts_inspected,
            "unique_subset_count": len(font_subsets_first_seen_rev),
            "incremental_injected_subsets": incremental_injected_subsets,
            "anomalies": font_anomalies,
            "has_font_tampering_signal": len(font_anomalies) > 0,
        },
    }
