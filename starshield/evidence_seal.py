#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Offline Tamper-Evident Evidence Chain Envelope & RFC 3161 Timestamping Engine (`starshield.evidence_seal`).

Pure Python >= 3.10 standard library (zero third-party runtime dependencies):
  1. Dual Pre/Post-Read SHA-256 Acquisition Invariance:
     - Traverses target directories via `dir_fd` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`) and opens
       regular files via `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` (strictly rejecting symlinks, FIFOs,
       sockets, and device nodes), verifying `pre_read_sha256 == post_read_sha256` alongside stable
       size, mtime_ns, ctime_ns, device, and inode to confirm no change was detected between reads.
  2. Pure-Stdlib ASN.1 / DER RFC 3161 Time-Stamp Protocol (TSP):
     - Offline construction of canonical DER `TimeStampReq` (`id-sha256`, 64-bit nonce, `certReq=TRUE`).
     - Strictly offline by default (`tsa_url=None`). Only when an explicit HTTPS `--tsa-url` is
       supplied (with public-IP anti-SSRF validation, DNS-pinned TLS socket connection, proxies
       disabled, and HTTP redirects disabled) does it transmit the 32-byte blind SHA-256
       `messageImprint`—zero bytes of evidence content ever leave the host.
     - Pure-stdlib bounded DER parser for `TimeStampResp` -> `ContentInfo (SignedData)` -> `TSTInfo`,
       verifying `PKIStatusInfo` (including `failInfo` bits), `id-sha256` `AlgorithmIdentifier`
       (absent or `NULL` parameter only), positional `TSTInfo` fields, exact `messageImprint` binding,
       `nonce` match, non-negative `serialNumber`, and `genTime` UTC timestamp.
  3. Honest Two-Layer Cryptographic Verification:
     - Layer 1 (`imprint_binding_verified`): Pure-stdlib DER structure, SHA-256 imprint, and nonce check.
     - Layer 2 (`cms_signature_verified`): Optional explicit X.509 CMS certificate-chain verification
       delegated to system `openssl ts -verify` with a caller-supplied CA bundle (`None` when not run;
       fail-closed whenever `--tsa-ca-file` is supplied and no valid TSR is present).
  4. Optional Local OpenSSH `Ed25519` (`SSHSIG`, namespace `starshield-evidence-v1`) Sealing & Verification,
     strictly enforcing `ssh-ed25519` key type in the SSHSIG payload.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import struct
import subprocess  # nosec B404
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from starshield import __version__
from starshield.ioc_validators import DEFAULT_EPHEMERAL_SALT, get_active_hmac_callable
from starshield.leveldb_log import SafeDiagnosticError, sanitize_utf8_str

SEAL_SCHEMA_VERSION = "starshield-evidence-seal/v1"
ED25519_SSHSIG_NAMESPACE = "starshield-evidence-v1"

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"

MAX_ASN1_DEPTH = 32
MAX_ASN1_NODES = 4096
MAX_TSR_BYTES = 1024 * 1024  # 1 MiB hard bound on RFC 3161 response
MAX_CA_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB hard bound on CA/chain files
MAX_SSHSIG_CHARS = 16384
MAX_SEAL_FILES = 2000
MAX_SEAL_TOTAL_MB = 512
MAX_VERIFY_ISSUES = 128
STREAM_CHUNK_BYTES = 128 * 1024

TSA_PRESETS: Dict[str, str] = {
    "digicert": "https://timestamp.digicert.com",
    "freetsa": "https://freetsa.org/tsr",
}

# RFC 6598 Shared Address Space (/10) & RFC 6052/8215 NAT64 prefixes constructed numerically
_RFC6598_SHARED_NET = ipaddress.IPv4Network((0x64400000, 10))
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")

_GEN_TIME_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_PKI_STATUS_NAMES: Dict[int, str] = {
    0: "granted",
    1: "grantedWithMods",
    2: "rejection",
    3: "waiting",
    4: "revocationWarning",
    5: "revocationNotification",
}

_PKI_FAIL_INFO_BITS: Dict[int, str] = {
    0: "badAlg",
    2: "badRequest",
    5: "badDataFormat",
    14: "timeNotAvailable",
    15: "unacceptedPolicy",
    16: "unacceptedExtension",
    17: "addInfoNotAvailable",
    25: "systemFailure",
}

EPISTEMIC_SEAL_NOTE = (
    "OBSERVED/DERIVED cryptographic digest and container timestamps confirm byte-level integrity "
    "from the moment of sealing onward; they do not prove authenticity or absence of alteration "
    "prior to acquisition. Pure-stdlib verification validates DER structure, SHA-256 messageImprint, "
    "and nonce binding; full X.509 CMS certificate-chain verification requires OpenSSL with a trusted CA file."
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical ASN.1 / DER Encoder & Bounded Decoder
# ---------------------------------------------------------------------------


def _der_len(length: int) -> bytes:
    if length < 0:
        raise ValueError("Negative DER length")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_encode_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Only non-negative ASN.1 INTEGER values are supported by RFC 3161 encoder")
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_encode_boolean(value: bool) -> bytes:
    return _der_tlv(0x01, b"\xff" if value else b"\x00")


def _der_encode_null() -> bytes:
    return b"\x05\x00"


def _der_encode_octet_string(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def _encode_base128_vlq(value: int) -> bytes:
    if value < 0:
        raise ValueError("Negative OID sub-identifier")
    if value == 0:
        return b"\x00"
    chunks: List[int] = []
    v = value
    while v > 0:
        chunks.append(v & 0x7F)
        v >>= 7
    out = bytearray()
    for i in range(len(chunks) - 1, -1, -1):
        out.append(chunks[i] | (0x80 if i > 0 else 0))
    return bytes(out)


def _der_encode_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip().split(".")]
    if len(parts) < 2 or parts[0] < 0 or parts[0] > 2 or parts[1] < 0 or (parts[0] < 2 and parts[1] >= 40):
        raise ValueError(f"Invalid ASN.1 OID: {oid}")
    out = bytearray(_encode_base128_vlq(parts[0] * 40 + parts[1]))
    for arc in parts[2:]:
        out.extend(_encode_base128_vlq(arc))
    return _der_tlv(0x06, bytes(out))


def _der_encode_sequence(items: List[bytes]) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("Empty ASN.1 OID payload")
    sub_ids: List[int] = []
    val = 0
    in_arc = False
    for b in raw:
        if not in_arc and b == 0x80:
            raise ValueError("Non-canonical leading 0x80 byte in OID sub-identifier")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if val > (1 << 128):
            raise ValueError("OID sub-identifier exceeds safety bound")
        if not (b & 0x80):
            sub_ids.append(val)
            val = 0
            in_arc = False
    if in_arc or not sub_ids:
        raise ValueError("Truncated multi-byte OID sub-identifier")
    first = sub_ids[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(sub_ids[1:])
    return ".".join(str(a) for a in arcs)


def _der_decode_integer(raw: bytes) -> int:
    if not raw or len(raw) > 512:
        raise ValueError("ASN.1 INTEGER empty or exceeds 512-byte bound")
    if len(raw) > 1:
        if (raw[0] == 0x00 and (raw[1] & 0x80) == 0) or (raw[0] == 0xFF and (raw[1] & 0x80) != 0):
            raise ValueError("Non-minimal DER INTEGER encoding")
    return int.from_bytes(raw, "big", signed=True)


def _der_decode_bit_string_flags(raw: bytes) -> List[str]:
    if not raw or len(raw) > 16:
        raise ValueError("Invalid PKIFailureInfo BIT STRING length")
    unused = raw[0]
    if unused > 7 or (len(raw) == 1 and unused != 0):
        raise ValueError("Invalid unused-bit count in BIT STRING")
    bits_bytes = raw[1:]
    if bits_bytes and unused > 0 and (bits_bytes[-1] & ((1 << unused) - 1)) != 0:
        raise ValueError("Non-zero padding bits in DER BIT STRING")
    total_bits = len(bits_bytes) * 8 - unused
    flags: List[str] = []
    for bit_idx in range(total_bits):
        byte_val = bits_bytes[bit_idx // 8]
        if byte_val & (0x80 >> (bit_idx % 8)):
            flags.append(_PKI_FAIL_INFO_BITS.get(bit_idx, f"bit_{bit_idx}"))
    return flags


def _der_decode_generalized_time(raw: bytes) -> str:
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("GeneralizedTime is not ASCII") from exc
    m = _GEN_TIME_RE.match(txt)
    if not m:
        raise ValueError("Unsupported or non-UTC GeneralizedTime format")
    yr, mo, dy, hh, mm, ss, frac = m.groups()
    sec_i = int(ss)
    leap_extra = 0
    if sec_i == 60:
        # RFC 5280/3161 leap second: clamp to 59 + 1s delta for UTC normalization
        sec_i = 59
        leap_extra = 1
    micro = int((frac or "").ljust(6, "0")[:6])
    dt = datetime(int(yr), int(mo), int(dy), int(hh), int(mm), sec_i, micro, tzinfo=timezone.utc)
    if leap_extra:
        dt = dt + timedelta(seconds=1)
    trimmed_frac = (frac or "").rstrip("0")
    if trimmed_frac and not leap_extra:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + trimmed_frac + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _der_parse_node(
    data: bytes,
    offset: int,
    end: int,
    depth: int,
    budget: List[int],
    *,
    recurse: bool = True,
) -> Tuple[Dict[str, Any], int]:
    """Parse one canonical DER TLV node within strict depth, length, and node-count bounds."""
    if depth > MAX_ASN1_DEPTH:
        raise ValueError("ASN.1 nesting depth exceeds safety limit")
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("ASN.1 node budget exceeded")
    if offset >= end:
        raise ValueError("Unexpected end of DER stream")

    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("High-tag-number ASN.1 encoding unsupported in RFC 3161 profile")
    pos = offset + 1
    if pos >= end:
        raise ValueError("Truncated DER length byte")

    len_b = data[pos]
    pos += 1
    if len_b == 0x80:
        raise ValueError("Indefinite BER length rejected (strict DER required)")
    if len_b < 0x80:
        length = len_b
    else:
        n_octets = len_b & 0x7F
        if n_octets > 4 or pos + n_octets > end:
            raise ValueError("Invalid or truncated DER long-form length")
        if data[pos] == 0x00:
            raise ValueError("Non-canonical leading zero in DER length")
        length = int.from_bytes(data[pos : pos + n_octets], "big")
        if length < 0x80:
            raise ValueError("Non-canonical long-form DER length for value < 128")
        pos += n_octets

    val_end = pos + length
    if val_end > end:
        raise ValueError("DER element length exceeds container boundary")

    constructed = bool(tag & 0x20)
    value_bytes = data[pos:val_end]
    children: List[Dict[str, Any]] | None = None
    if constructed and recurse:
        children = []
        cpos = pos
        while cpos < val_end:
            child, cpos = _der_parse_node(data, cpos, val_end, depth + 1, budget, recurse=True)
            children.append(child)
    node = {
        "tag": tag,
        "constructed": constructed,
        "value": value_bytes,
        "children": children,
    }
    return node, val_end


def _der_parse_children_shallow(data: bytes, budget: List[int], depth: int = 1) -> List[Dict[str, Any]]:
    """Parse immediate TLV children of a constructed element without recursing into opaque subtrees."""
    out: List[Dict[str, Any]] = []
    pos = 0
    end = len(data)
    while pos < end:
        child, pos = _der_parse_node(data, pos, end, depth, budget, recurse=False)
        out.append(child)
    return out


def _der_parse_root(data: bytes, *, recurse: bool = True) -> Dict[str, Any]:
    if not data:
        raise ValueError("Empty DER payload")
    if len(data) > MAX_TSR_BYTES:
        raise ValueError(f"DER payload exceeds {MAX_TSR_BYTES} byte limit")
    budget = [MAX_ASN1_NODES]
    node, next_pos = _der_parse_node(data, 0, len(data), 0, budget, recurse=recurse)
    if next_pos != len(data):
        raise ValueError("Trailing bytes after root DER structure")
    return node


# ---------------------------------------------------------------------------
# RFC 3161 Request Construction, Pinned Blind HTTPS TSA Client & Offline Verifier
# ---------------------------------------------------------------------------


def build_rfc3161_request(
    digest_hex: str,
    *,
    nonce: int | None = None,
    cert_req: bool = True,
    policy_oid: str | None = None,
) -> Tuple[bytes, int]:
    """Construct a canonical DER RFC 3161 TimeStampReq for a 32-byte SHA-256 hex digest."""
    norm = (digest_hex or "").strip().lower()
    if not _SHA256_HEX_RE.match(norm):
        raise ValueError("RFC 3161 messageImprint requires a 64-character lowercase SHA-256 hex digest")
    digest_bytes = bytes.fromhex(norm)
    use_nonce = secrets.randbits(63) | 1 if nonce is None else int(nonce)
    if use_nonce < 0 or use_nonce >= (1 << 128):
        raise ValueError("RFC 3161 nonce must be in [0, 2^128)")

    alg_id = _der_encode_sequence([_der_encode_oid(OID_SHA256), _der_encode_null()])
    msg_imprint = _der_encode_sequence([alg_id, _der_encode_octet_string(digest_bytes)])
    fields: List[bytes] = [_der_encode_integer(1), msg_imprint]
    if policy_oid:
        fields.append(_der_encode_oid(policy_oid))
    fields.append(_der_encode_integer(use_nonce))
    if cert_req:
        fields.append(_der_encode_boolean(True))
    return _der_encode_sequence(fields), use_nonce


def build_synthetic_rfc3161_response(
    digest_hex: str,
    *,
    nonce: int | None = None,
    gen_time_utc: str = "2026-01-15T12:00:00Z",
    serial_number: int = 0x53544152534849454C44,
    policy_oid: str = "1.3.6.1.4.1.55555.1.1",
) -> bytes:
    """Build a structurally valid synthetic DER RFC 3161 TimeStampResp for clean-room tests/demos.

    Contains a structurally valid `PKIStatusInfo(granted)` and `SignedData`/`TSTInfo` binding the
    given SHA-256 `messageImprint` and `nonce`, with empty `signerInfos` (NOT cryptographically signed
    by a real X.509 TSA).
    """
    norm = (digest_hex or "").strip().lower()
    if not _SHA256_HEX_RE.match(norm):
        raise ValueError("Synthetic TSR requires a 64-character SHA-256 hex digest")
    dt = datetime.fromisoformat(gen_time_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    gt_bytes = dt.strftime("%Y%m%d%H%M%SZ").encode("ascii")

    alg_id = _der_encode_sequence([_der_encode_oid(OID_SHA256), _der_encode_null()])
    msg_imprint = _der_encode_sequence([alg_id, _der_encode_octet_string(bytes.fromhex(norm))])
    tst_fields: List[bytes] = [
        _der_encode_integer(1),
        _der_encode_oid(policy_oid),
        msg_imprint,
        _der_encode_integer(serial_number),
        _der_tlv(0x18, gt_bytes),  # GeneralizedTime
    ]
    if nonce is not None:
        tst_fields.append(_der_encode_integer(int(nonce)))
    tst_info_der = _der_encode_sequence(tst_fields)

    encap_content_info = _der_encode_sequence(
        [
            _der_encode_oid(OID_TST_INFO),
            _der_tlv(0xA0, _der_encode_octet_string(tst_info_der)),
        ]
    )
    signed_data = _der_encode_sequence(
        [
            _der_encode_integer(3),  # CMS version 3
            _der_tlv(0x31, alg_id),  # digestAlgorithms SET OF AlgorithmIdentifier
            encap_content_info,
            _der_tlv(0x31, b""),  # empty signerInfos (synthetic non-cryptographic fixture)
        ]
    )
    content_info = _der_encode_sequence(
        [
            _der_encode_oid(OID_SIGNED_DATA),
            _der_tlv(0xA0, signed_data),
        ]
    )
    pki_status_info = _der_encode_sequence([_der_encode_integer(0)])
    return _der_encode_sequence([pki_status_info, content_info])


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _RFC6598_SHARED_NET:
            return True
    else:
        if ip_obj in _NAT64_WELL_KNOWN_NET or ip_obj in _NAT64_LOCAL_NET:
            return True
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            srv, cli = ip_obj.teredo
            if _is_blocked_ip(srv) or _is_blocked_ip(cli):
                return True
    return False


def _resolve_and_validate_tsa(tsa_url: str, *, resolve_dns: bool = True) -> Tuple[str, str, List[str]]:
    """Validate public HTTPS TSA URL and return `(clean_url, hostname, validated_public_ips)`."""
    raw = (tsa_url or "").strip()
    if raw.lower() in TSA_PRESETS:
        raw = TSA_PRESETS[raw.lower()]
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise SafeDiagnosticError("RFC 3161 --tsa-url must use https:// (or preset: digicert, freetsa)")
    if parsed.username or parsed.password:
        raise SafeDiagnosticError("Credentials are forbidden in --tsa-url")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SafeDiagnosticError("Invalid port in --tsa-url") from exc
    if port is not None and port != 443:
        raise SafeDiagnosticError("RFC 3161 --tsa-url only allows standard HTTPS port 443")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if (
        not host
        or host in {"localhost", "localhost.localdomain"}
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".localhost")
    ):
        raise SafeDiagnosticError("Refusing local or private hostname in --tsa-url")

    try:
        direct_ip = ipaddress.ip_address(host)
    except ValueError:
        direct_ip = None

    validated_ips: List[str] = []
    if direct_ip is not None:
        if _is_blocked_ip(direct_ip):
            raise SafeDiagnosticError("Refusing non-public IP address in --tsa-url (SSRF protection)")
        validated_ips.append(str(direct_ip))
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SafeDiagnosticError("Unable to resolve TSA hostname") from exc
        if not infos:
            raise SafeDiagnosticError("TSA hostname resolved to no addresses")
        seen_ips: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            ip_str = str(sockaddr[0]).split("%", 1)[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_blocked_ip(ip_obj):
                raise SafeDiagnosticError("TSA hostname resolved to a private/loopback/shared address (SSRF blocked)")
            norm_ip = str(ip_obj)
            if norm_ip not in seen_ips:
                seen_ips.add(norm_ip)
                validated_ips.append(norm_ip)
    return raw, host, validated_ips


def validate_public_tsa_url(tsa_url: str, *, resolve_dns: bool = True) -> str:
    """Resolve preset names and enforce HTTPS-only public-IP anti-SSRF rules for TSA endpoints."""
    clean_url, _host, _ips = _resolve_and_validate_tsa(tsa_url, resolve_dns=resolve_dns)
    return clean_url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, "HTTP redirects disabled for RFC 3161 TSA requests", headers, fp)


def _make_pinned_https_handler(pinned_ip: str, expected_sni: str) -> urllib.request.HTTPSHandler:
    """Create an HTTPSHandler that connects directly to a pre-validated public IP (blocking DNS rebinding)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = socket.create_connection((pinned_ip, 443), timeout=self.timeout)
            try:
                self.sock = ctx.wrap_socket(raw_sock, server_hostname=expected_sni)
            except Exception:
                raw_sock.close()
                raise

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_PinnedHTTPSConnection, req)

    return _PinnedHTTPSHandler(context=ctx)


def request_rfc3161_timestamp(
    digest_hex: str,
    tsa_url: str,
    *,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    """Send ONLY the 32-byte blind SHA-256 hash to a validated, DNS-pinned public HTTPS RFC 3161 TSA."""
    clean_url, host, validated_ips = _resolve_and_validate_tsa(tsa_url, resolve_dns=True)
    if not validated_ips:
        raise SafeDiagnosticError("TSA hostname resolved to no usable public IP address")
    tsq_bytes, nonce = build_rfc3161_request(digest_hex, cert_req=True)

    # Strictly isolated opener: proxies disabled, redirects disabled, only pinned HTTPS allowed
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(_make_pinned_https_handler(validated_ips[0], host))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())

    req = urllib.request.Request(
        clean_url,
        data=tsq_bytes,
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "Host": host,
            "User-Agent": f"starshield-forensics/{__version__}",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=max(1.0, min(float(timeout_sec), 30.0))) as resp:
            tsr_bytes = resp.read(MAX_TSR_BYTES + 1)
            http_status = int(getattr(resp, "status", 200))
    except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as exc:
        raise SafeDiagnosticError("RFC 3161 TSA network request failed") from exc
    if http_status != 200:
        raise SafeDiagnosticError(f"RFC 3161 TSA returned non-200 HTTP status ({http_status})")
    if len(tsr_bytes) > MAX_TSR_BYTES:
        raise SafeDiagnosticError(f"RFC 3161 TSA response exceeds {MAX_TSR_BYTES} byte safety bound")

    parsed = parse_rfc3161_timestamp_response(tsr_bytes, expected_sha256=digest_hex, expected_nonce=nonce)
    if not parsed.get("imprint_binding_verified"):
        raise SafeDiagnosticError("RFC 3161 TSA response failed DER, PKIStatus, SHA-256 imprint, or nonce validation")
    return {
        "tsa_url": clean_url,
        "http_status": http_status,
        "blind_hash_only_transmitted": True,
        "tsq_sha256": hashlib.sha256(tsq_bytes).hexdigest(),
        "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
        "nonce": str(nonce),
        "tsq_base64": base64.b64encode(tsq_bytes).decode("ascii"),
        "tsr_base64": base64.b64encode(tsr_bytes).decode("ascii"),
        "verification": parsed,
    }


def parse_rfc3161_timestamp_response(
    tsr_bytes: bytes,
    *,
    expected_sha256: str | None = None,
    expected_nonce: int | None = None,
) -> Dict[str, Any]:
    """Parse and validate a DER RFC 3161 TimeStampResp strictly in Python stdlib (zero crash on fuzz input)."""
    out: Dict[str, Any] = {
        "valid_der": False,
        "pki_status": None,
        "pki_status_name": None,
        "status_strings": [],
        "fail_info": [],
        "has_timestamp_token": bool(0),
        "signed_data_version": None,
        "certificate_count": 0,
        "signer_count": 0,
        "policy_oid": None,
        "hash_algorithm_oid": None,
        "message_imprint_sha256": None,
        "serial_number_hex": None,
        "gen_time_utc": None,
        "nonce": None,
        "imprint_matches_expected": None,
        "nonce_matches_expected": None,
        "imprint_binding_verified": False,
        "cms_signature_verified": None,
        "cms_verification_note": (
            "Pure-stdlib check verifies DER structure, SHA-256 messageImprint, and nonce binding only; "
            "pass --tsa-ca-file with system OpenSSL for X.509 CMS certificate-chain verification."
        ),
        "errors": [],
    }
    try:
        # Parse root shallowly first so opaque SignedData certs/CRLs cannot blow MAX_ASN1_NODES
        budget = [MAX_ASN1_NODES]
        root = _der_parse_root(tsr_bytes, recurse=False)
        if root["tag"] != 0x30:
            raise ValueError("TimeStampResp root is not a SEQUENCE")
        root_children = _der_parse_children_shallow(root["value"], budget, depth=1)
        if not root_children or len(root_children) > 2:
            raise ValueError("TimeStampResp must contain 1 or 2 elements (PKIStatusInfo [, TimeStampToken])")
        out["valid_der"] = True

        # 1. PKIStatusInfo ::= SEQUENCE { status, statusString OPTIONAL, failInfo OPTIONAL }
        status_node = _der_parse_root(
            _der_tlv(root_children[0]["tag"], root_children[0]["value"]),
            recurse=True,
        )
        if status_node["tag"] != 0x30 or not status_node["children"] or len(status_node["children"]) > 3:
            raise ValueError("PKIStatusInfo is not a valid SEQUENCE")
        status_int_node = status_node["children"][0]
        if status_int_node["tag"] != 0x02:
            raise ValueError("PKIStatusInfo.status is not an INTEGER")
        pki_status = _der_decode_integer(status_int_node["value"])
        out["pki_status"] = pki_status
        out["pki_status_name"] = _PKI_STATUS_NAMES.get(pki_status, f"unknown({pki_status})")

        for extra in status_node["children"][1:]:
            if extra["tag"] == 0x30 and extra["children"]:
                for s_node in extra["children"][:8]:
                    if s_node["tag"] in (0x0C, 0x13, 0x16):
                        out["status_strings"].append(
                            sanitize_utf8_str(s_node["value"].decode("utf-8", errors="replace"))[:160]
                        )
            elif extra["tag"] == 0x03:
                out["fail_info"] = _der_decode_bit_string_flags(extra["value"])

        if pki_status not in (0, 1):
            out["errors"].append(f"TSA returned non-granted PKIStatus={pki_status} ({out['pki_status_name']})")
            return out

        if len(root_children) < 2:
            out["errors"].append("TimeStampResp missing TimeStampToken ContentInfo")
            return out

        # 2. ContentInfo (SignedData) — parsed shallowly around certs/CRLs/signerInfos
        token_node = root_children[1]
        if token_node["tag"] != 0x30:
            raise ValueError("TimeStampToken is not a valid ContentInfo SEQUENCE")
        token_children = _der_parse_children_shallow(token_node["value"], budget, depth=2)
        if len(token_children) != 2:
            raise ValueError("TimeStampToken ContentInfo must contain exactly 2 fields")
        ct_node, content_explicit = token_children[0], token_children[1]
        if ct_node["tag"] != 0x06 or _der_decode_oid(ct_node["value"]) != OID_SIGNED_DATA:
            raise ValueError("TimeStampToken contentType is not id-signedData")
        if content_explicit["tag"] != 0xA0:
            raise ValueError("TimeStampToken missing [0] EXPLICIT SignedData")
        ce_children = _der_parse_children_shallow(content_explicit["value"], budget, depth=3)
        if len(ce_children) != 1 or ce_children[0]["tag"] != 0x30:
            raise ValueError("SignedData is not a single SEQUENCE inside [0] EXPLICIT")

        sd_children = _der_parse_children_shallow(ce_children[0]["value"], budget, depth=4)
        if len(sd_children) < 4:
            raise ValueError("SignedData must contain version, digestAlgorithms, encapContentInfo, and signerInfos")
        if sd_children[0]["tag"] != 0x02:
            raise ValueError("SignedData.version is not an INTEGER")
        out["signed_data_version"] = _der_decode_integer(sd_children[0]["value"])
        if sd_children[1]["tag"] != 0x31:
            raise ValueError("SignedData.digestAlgorithms is not a SET")
        if sd_children[-1]["tag"] != 0x31:
            raise ValueError("SignedData.signerInfos is not a SET")
        out["signer_count"] = len(_der_parse_children_shallow(sd_children[-1]["value"], budget, depth=5))
        for opt_sd in sd_children[3:-1]:
            if opt_sd["tag"] == 0xA0:
                out["certificate_count"] = len(_der_parse_children_shallow(opt_sd["value"], budget, depth=5))
            elif opt_sd["tag"] != 0xA1:
                raise ValueError("Unexpected element tag inside SignedData")
        out["has_timestamp_token"] = True

        # encapContentInfo ::= SEQUENCE { eContentType, [0] EXPLICIT OCTET STRING }
        encap_ci = sd_children[2]
        if encap_ci["tag"] != 0x30:
            raise ValueError("encapContentInfo is not a SEQUENCE")
        eci_children = _der_parse_children_shallow(encap_ci["value"], budget, depth=5)
        if len(eci_children) != 2:
            raise ValueError("encapContentInfo must contain exactly 2 fields")
        ect_node, econtent_explicit = eci_children[0], eci_children[1]
        if ect_node["tag"] != 0x06 or _der_decode_oid(ect_node["value"]) != OID_TST_INFO:
            raise ValueError("encapContentInfo eContentType is not id-ct-TSTInfo")
        if econtent_explicit["tag"] != 0xA0:
            raise ValueError("encapContentInfo missing [0] EXPLICIT OCTET STRING")
        ec_children = _der_parse_children_shallow(econtent_explicit["value"], budget, depth=6)
        if len(ec_children) != 1 or ec_children[0]["tag"] != 0x04:
            raise ValueError("TSTInfo wrapper is not a single OCTET STRING")

        # 3. TSTInfo (strict positional RFC 3161 §2.4.2 parser)
        tst_root = _der_parse_root(ec_children[0]["value"], recurse=True)
        if tst_root["tag"] != 0x30 or len(tst_root["children"] or []) < 5:
            raise ValueError("TSTInfo is not a valid SEQUENCE with >= 5 fields")
        tc = tst_root["children"]
        if tc[0]["tag"] != 0x02 or _der_decode_integer(tc[0]["value"]) != 1:
            raise ValueError("TSTInfo version must be 1")
        if tc[1]["tag"] != 0x06:
            raise ValueError("TSTInfo policy is not an OID")
        out["policy_oid"] = _der_decode_oid(tc[1]["value"])

        # messageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
        mi_node = tc[2]
        if mi_node["tag"] != 0x30 or len(mi_node["children"] or []) != 2:
            raise ValueError("TSTInfo messageImprint is not a 2-element SEQUENCE")
        alg_seq, hash_oct = mi_node["children"][0], mi_node["children"][1]
        alg_ch = alg_seq["children"] or []
        if alg_seq["tag"] != 0x30 or not (1 <= len(alg_ch) <= 2) or alg_ch[0]["tag"] != 0x06:
            raise ValueError("messageImprint.hashAlgorithm is invalid")
        if len(alg_ch) == 2 and not (alg_ch[1]["tag"] == 0x05 and alg_ch[1]["value"] == b""):
            raise ValueError("messageImprint.hashAlgorithm has invalid non-NULL parameter")
        alg_oid = _der_decode_oid(alg_ch[0]["value"])
        out["hash_algorithm_oid"] = alg_oid
        if hash_oct["tag"] != 0x04:
            raise ValueError("messageImprint.hashedMessage is not an OCTET STRING")
        imprint_hex = hash_oct["value"].hex()
        out["message_imprint_sha256"] = imprint_hex if alg_oid == OID_SHA256 and len(hash_oct["value"]) == 32 else None

        if tc[3]["tag"] != 0x02:
            raise ValueError("TSTInfo serialNumber is not an INTEGER")
        serial_int = _der_decode_integer(tc[3]["value"])
        if serial_int < 0:
            raise ValueError("TSTInfo serialNumber must be non-negative")
        s_hex = f"{serial_int:x}"
        out["serial_number_hex"] = ("0" + s_hex) if (len(s_hex) % 2) else s_hex

        if tc[4]["tag"] != 0x18:
            raise ValueError("TSTInfo genTime is not a GeneralizedTime")
        out["gen_time_utc"] = _der_decode_generalized_time(tc[4]["value"])

        # Positional RFC 3161 §2.4.2 optional fields:
        #   accuracy (0x30), ordering (0x01), nonce (0x02), tsa ([0] 0xA0), extensions ([1] 0xA1)
        idx = 5
        found_nonce: int | None = None
        if idx < len(tc) and tc[idx]["tag"] == 0x30:
            idx += 1  # accuracy
        if idx < len(tc) and tc[idx]["tag"] == 0x01:
            if tc[idx]["value"] not in (b"\x00", b"\xff"):
                raise ValueError("Non-canonical DER BOOLEAN in TSTInfo.ordering")
            idx += 1  # ordering
        if idx < len(tc) and tc[idx]["tag"] == 0x02:
            found_nonce = _der_decode_integer(tc[idx]["value"])
            idx += 1  # nonce
        if idx < len(tc) and tc[idx]["tag"] == 0xA0:
            idx += 1  # tsa [0] GeneralName
        if idx < len(tc) and tc[idx]["tag"] == 0xA1:
            idx += 1  # extensions [1] IMPLICIT Extensions
        if idx != len(tc):
            raise ValueError("Unexpected, duplicate, or out-of-order optional field in TSTInfo")
        out["nonce"] = str(found_nonce) if found_nonce is not None else None

        if alg_oid != OID_SHA256 or len(hash_oct["value"]) != 32:
            out["errors"].append("Unsupported or non-SHA256 messageImprint algorithm OID")
            return out

        imprint_ok = True
        if expected_sha256 is not None:
            norm_exp = expected_sha256.strip().lower()
            imprint_ok = bool(_SHA256_HEX_RE.match(norm_exp)) and hmac.compare_digest(imprint_hex, norm_exp)
            out["imprint_matches_expected"] = imprint_ok
            if not imprint_ok:
                out["errors"].append("TSTInfo messageImprint SHA-256 does not match envelope digest")

        nonce_ok = True
        if expected_nonce is not None:
            nonce_ok = found_nonce is not None and hmac.compare_digest(str(found_nonce), str(int(expected_nonce)))
            out["nonce_matches_expected"] = nonce_ok
            if not nonce_ok:
                out["errors"].append("TSTInfo nonce missing or does not match request nonce")

        out["imprint_binding_verified"] = bool(imprint_ok and nonce_ok and not out["errors"])
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        out["errors"].append(str(exc)[:240])
    return out


def verify_rfc3161_openssl_cms(
    tsr_bytes: bytes,
    digest_hex: str,
    ca_file: Path,
    *,
    untrusted_chain_file: Path | None = None,
) -> Tuple[bool, str]:
    """Optional Layer-2 cryptographic verification via system `openssl ts -verify` (shell=False)."""
    if len(tsr_bytes) > MAX_TSR_BYTES:
        return False, f"TSR exceeds {MAX_TSR_BYTES} byte safety bound"
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return False, "System 'openssl' binary not available on PATH"
    norm = (digest_hex or "").strip().lower()
    if not _SHA256_HEX_RE.match(norm):
        return False, "Invalid 64-hex SHA-256 digest"
    try:
        st_ca = os.lstat(ca_file)
    except OSError:
        return False, "Trusted --tsa-ca-file does not exist or is unreadable"
    if stat.S_ISLNK(st_ca.st_mode) or not stat.S_ISREG(st_ca.st_mode) or st_ca.st_size > MAX_CA_FILE_BYTES:
        return False, "Trusted --tsa-ca-file must be a bounded regular non-symlink file"
    if untrusted_chain_file is not None:
        try:
            st_un = os.lstat(untrusted_chain_file)
        except OSError:
            return False, "Untrusted chain file does not exist or is unreadable"
        if stat.S_ISLNK(st_un.st_mode) or not stat.S_ISREG(st_un.st_mode) or st_un.st_size > MAX_CA_FILE_BYTES:
            return False, "Untrusted chain file must be a bounded regular non-symlink file"

    with tempfile.TemporaryDirectory() as td:
        tsr_path = Path(td) / "token.tsr"
        tsr_path.write_bytes(tsr_bytes)
        cmd = [openssl_bin, "ts", "-verify", "-in", str(tsr_path), "-digest", norm, "-CAfile", str(ca_file)]
        if untrusted_chain_file is not None:
            cmd.extend(["-untrusted", str(untrusted_chain_file)])
        try:
            proc = subprocess.run(  # nosec B603
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return False, "OpenSSL ts -verify timed out or failed to execute"
        detail = (proc.stdout + " " + proc.stderr).strip()[:240]
        return (proc.returncode == 0 and "Verification: OK" in proc.stdout), detail


# ---------------------------------------------------------------------------
# Optional Local OpenSSH Ed25519 (`SSHSIG`) Signing & Verification
# ---------------------------------------------------------------------------


def _extract_sshsig_pubkey_type(signature_armored: str) -> str | None:
    """Parse OpenSSH SSHSIG armored blob in pure stdlib and return embedded public key algorithm name."""
    if not isinstance(signature_armored, str) or len(signature_armored) > MAX_SSHSIG_CHARS:
        return None
    lines = [ln.strip() for ln in signature_armored.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN SSH SIGNATURE-----" or lines[-1] != "-----END SSH SIGNATURE-----":
        return None
    try:
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
    except (ValueError, TypeError):
        return None
    if len(blob) < 18 or blob[:6] != b"SSHSIG":
        return None
    ver = struct.unpack(">I", blob[6:10])[0]
    if ver != 1:
        return None
    pk_len = struct.unpack(">I", blob[10:14])[0]
    if pk_len < 4 or 14 + pk_len > len(blob):
        return None
    pk_blob = blob[14 : 14 + pk_len]
    kt_len = struct.unpack(">I", pk_blob[:4])[0]
    if kt_len == 0 or 4 + kt_len > len(pk_blob):
        return None
    try:
        return pk_blob[4 : 4 + kt_len].decode("ascii")
    except UnicodeDecodeError:
        return None


def sign_canonical_bytes_ed25519(canonical_bytes: bytes, key_path: Path) -> Dict[str, Any]:
    """Sign canonical envelope bytes using OpenSSH `ssh-keygen -Y sign` strictly enforcing `ssh-ed25519`."""
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise SafeDiagnosticError("System 'ssh-keygen' binary not found on PATH for Ed25519 SSHSIG signing")
    try:
        st_k = os.lstat(key_path)
    except OSError as exc:
        raise SafeDiagnosticError("Ed25519 signing key does not exist or is unreadable") from exc
    if stat.S_ISLNK(st_k.st_mode) or not stat.S_ISREG(st_k.st_mode):
        raise SafeDiagnosticError("Ed25519 signing key must be an existing regular non-symlink file")
    env = dict(os.environ)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    with tempfile.TemporaryDirectory() as td:
        payload_p = Path(td) / "envelope.bin"
        payload_p.write_bytes(canonical_bytes)
        try:
            proc = subprocess.run(  # nosec B603
                [ssh_keygen, "-Y", "sign", "-f", str(key_path), "-n", ED25519_SSHSIG_NAMESPACE, str(payload_p)],
                stdin=subprocess.DEVNULL,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise SafeDiagnosticError("ssh-keygen -Y sign timed out or failed to execute") from exc
        sig_p = Path(str(payload_p) + ".sig")
        if proc.returncode != 0 or not sig_p.is_file():
            raise SafeDiagnosticError("ssh-keygen -Y sign failed (ensure unencrypted Ed25519 key or ssh-agent access)")
        sig_armored = sig_p.read_text(encoding="utf-8").strip()
        key_type = _extract_sshsig_pubkey_type(sig_armored)
        if key_type != "ssh-ed25519":
            raise SafeDiagnosticError("Only ssh-ed25519 signing keys are accepted by StarShield Ed25519 sealer")
        return {
            "scheme": "openssh-sshsig-ed25519",
            "namespace": ED25519_SSHSIG_NAMESPACE,
            "signature_armored": sig_armored,
            "signature_sha256": hashlib.sha256(sig_armored.encode("utf-8")).hexdigest(),
        }


def verify_canonical_bytes_ed25519(
    canonical_bytes: bytes,
    signature_armored: str,
    allowed_signers_file: Path,
    signer_identity: str,
) -> Tuple[bool, str]:
    """Verify an OpenSSH `ssh-ed25519` SSHSIG signature using `ssh-keygen -Y verify` (shell=False)."""
    if not isinstance(signature_armored, str) or len(signature_armored) > MAX_SSHSIG_CHARS:
        return False, "Signature payload missing or exceeds safety size bound"
    key_type = _extract_sshsig_pubkey_type(signature_armored)
    if key_type != "ssh-ed25519":
        return False, "Rejected non-Ed25519 or malformed OpenSSH SSHSIG signature"
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        return False, "System 'ssh-keygen' binary not found on PATH"
    try:
        st_as = os.lstat(allowed_signers_file)
    except OSError:
        return False, "Allowed signers file does not exist or is unreadable"
    if stat.S_ISLNK(st_as.st_mode) or not stat.S_ISREG(st_as.st_mode) or st_as.st_size > MAX_CA_FILE_BYTES:
        return False, "Allowed signers file must be a bounded regular non-symlink file"
    ident = (signer_identity or "").strip()
    if not ident or any(c in ident for c in "\r\n\x00"):
        return False, "Invalid signer identity"
    with tempfile.TemporaryDirectory() as td:
        sig_p = Path(td) / "envelope.sig"
        sig_p.write_text(signature_armored.strip() + "\n", encoding="utf-8")
        try:
            proc = subprocess.run(  # nosec B603
                [
                    ssh_keygen,
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_signers_file),
                    "-I",
                    ident,
                    "-n",
                    ED25519_SSHSIG_NAMESPACE,
                    "-s",
                    str(sig_p),
                ],
                input=canonical_bytes,
                capture_output=True,
                timeout=15,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return False, "ssh-keygen -Y verify timed out or failed to execute"
        msg = (proc.stdout.decode("utf-8", errors="replace") + " " + proc.stderr.decode("utf-8", errors="replace")).strip()
        return proc.returncode == 0, msg[:240]


# ---------------------------------------------------------------------------
# Dual Pre/Post-Read SHA-256 Evidence Sealing & Envelope Verification
# ---------------------------------------------------------------------------


def _ensure_valid_utf8_filename(name: str) -> None:
    try:
        name.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SafeDiagnosticError("Refusing non-UTF-8 / surrogate-escaped filename in evidence tree") from exc


def _open_regular_nofollow_fd(path_or_name: str, *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path_or_name, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise SafeDiagnosticError("Refusing symbolic link, non-regular object, or unreadable evidence file") from exc
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode):
            raise SafeDiagnosticError("Refusing to seal non-regular filesystem object")
        return fd
    except Exception:
        os.close(fd)
        raise


def _hash_open_fd(fd: int, max_bytes: int) -> Tuple[str, int, str, int, int, int, int]:
    """Stream-hash an open regular file FD from offset 0; return (sha, size, mtime_utc, dev, ino, mtime_ns, ctime_ns)."""
    os.lseek(fd, 0, os.SEEK_SET)
    st_pre = os.fstat(fd)
    if not stat.S_ISREG(st_pre.st_mode):
        raise SafeDiagnosticError("Opened descriptor is not a regular file")
    if st_pre.st_size > max_bytes:
        raise SafeDiagnosticError(f"File exceeds --max-mb safety bound ({max_bytes} bytes)")

    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, STREAM_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SafeDiagnosticError(f"File grew beyond --max-mb safety bound ({max_bytes} bytes)")
        h.update(chunk)
    st_post = os.fstat(fd)
    mtime_utc = datetime.fromtimestamp(st_post.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        h.hexdigest(),
        total,
        mtime_utc,
        int(st_post.st_dev),
        int(st_post.st_ino),
        int(st_post.st_mtime_ns),
        int(st_post.st_ctime_ns),
    )


def _dual_hash_regular_entry(
    name: str,
    max_bytes: int,
    *,
    dir_fd: int | None = None,
) -> Tuple[str, str, int, str, str, bool]:
    """Read a regular file twice via an anchored no-follow FD and check digest, size, inode, mtime, and ctime."""
    fd = _open_regular_nofollow_fd(name, dir_fd=dir_fd)
    try:
        pre_sha, pre_size, pre_mtime, pre_dev, pre_ino, pre_mns, pre_cns = _hash_open_fd(fd, max_bytes)
        post_sha, post_size, post_mtime, post_dev, post_ino, post_mns, post_cns = _hash_open_fd(fd, max_bytes)
        st_cur = os.lstat(name, dir_fd=dir_fd)
        same_dirent = (
            stat.S_ISREG(st_cur.st_mode)
            and int(st_cur.st_dev) == pre_dev
            and int(st_cur.st_ino) == pre_ino
        )
        invariant = (
            same_dirent
            and hmac.compare_digest(pre_sha, post_sha)
            and pre_size == post_size
            and pre_dev == post_dev
            and pre_ino == post_ino
            and pre_mns == post_mns
            and pre_cns == post_cns
        )
        return pre_sha, post_sha, pre_size, pre_mtime, post_mtime, invariant
    finally:
        os.close(fd)


def _seal_directory_dirfd(
    root_dir: Path,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int = MAX_SEAL_FILES,
) -> Tuple[List[Dict[str, Any]], int, bool]:
    """Recursively hash all regular files under `root_dir` using pinned `O_DIRECTORY | O_NOFOLLOW` dir_fds."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(str(root_dir), dir_flags)
    except OSError as exc:
        raise SafeDiagnosticError("Evidence target directory is a symlink or unreadable") from exc

    items: List[Dict[str, Any]] = []
    total_bytes = 0
    all_invariant = True

    def _visit(cur_fd: int, rel_prefix: str) -> None:
        nonlocal total_bytes, all_invariant
        entries = sorted(os.listdir(cur_fd))
        subdirs: List[Tuple[str, str]] = []
        for name in entries:
            _ensure_valid_utf8_filename(name)
            st_e = os.lstat(name, dir_fd=cur_fd)
            if stat.S_ISLNK(st_e.st_mode):
                raise SafeDiagnosticError("Refusing symbolic link inside evidence tree")
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if stat.S_ISDIR(st_e.st_mode):
                subdirs.append((name, rel))
            elif stat.S_ISREG(st_e.st_mode):
                if len(items) >= max_files:
                    raise SafeDiagnosticError(f"Evidence directory exceeds max_files={max_files} safety cap")
                pre_sha, post_sha, fsize, pre_mt, post_mt, inv = _dual_hash_regular_entry(
                    name,
                    max_file_bytes,
                    dir_fd=cur_fd,
                )
                total_bytes += fsize
                if total_bytes > max_total_bytes:
                    raise SafeDiagnosticError("Total evidence bytes exceed safety limit")
                if not inv:
                    all_invariant = False
                items.append(
                    {
                        "rel_path": rel,
                        "size_bytes": fsize,
                        "sha256": pre_sha,
                        "pre_read_sha256": pre_sha,
                        "post_read_sha256": post_sha,
                        "read_only_invariant": inv,
                        "mtime_utc": post_mt,
                        "pre_read_mtime_utc": pre_mt,
                    }
                )
            else:
                raise SafeDiagnosticError("Refusing non-regular object inside evidence tree")

        for dname, drel in subdirs:
            try:
                sub_fd = os.open(dname, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise SafeDiagnosticError("Refusing symbolic-link or unreadable subdirectory inside evidence tree") from exc
            try:
                _visit(sub_fd, drel)
            finally:
                os.close(sub_fd)

    try:
        _visit(root_fd, "")
    finally:
        os.close(root_fd)

    items.sort(key=lambda x: str(x["rel_path"]))
    return items, total_bytes, all_invariant


def _hash_directory_dirfd_once(
    root_dir: Path,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int = MAX_SEAL_FILES,
) -> Dict[str, Tuple[str, int]]:
    """Single-pass pinned `dir_fd` hash map for live verification against an envelope."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(str(root_dir), dir_flags)
    except OSError as exc:
        raise SafeDiagnosticError("Target directory is missing, symlinked, or unreadable") from exc

    out_map: Dict[str, Tuple[str, int]] = {}
    total_bytes = 0

    def _visit(cur_fd: int, rel_prefix: str) -> None:
        nonlocal total_bytes
        entries = sorted(os.listdir(cur_fd))
        subdirs: List[Tuple[str, str]] = []
        for name in entries:
            _ensure_valid_utf8_filename(name)
            st_e = os.lstat(name, dir_fd=cur_fd)
            if stat.S_ISLNK(st_e.st_mode):
                raise SafeDiagnosticError("Refusing symbolic link inside verification target tree")
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if stat.S_ISDIR(st_e.st_mode):
                subdirs.append((name, rel))
            elif stat.S_ISREG(st_e.st_mode):
                if len(out_map) >= max_files:
                    raise SafeDiagnosticError(f"Target directory exceeds max_files={max_files} safety cap")
                fd = _open_regular_nofollow_fd(name, dir_fd=cur_fd)
                try:
                    sha, sz, _, _, _, _, _ = _hash_open_fd(fd, max_file_bytes)
                finally:
                    os.close(fd)
                total_bytes += sz
                if total_bytes > max_total_bytes:
                    raise SafeDiagnosticError("Target directory exceeds total verification byte safety bound")
                out_map[rel] = (sha, sz)
            else:
                raise SafeDiagnosticError("Refusing non-regular object inside verification target tree")
        for dname, drel in subdirs:
            try:
                sub_fd = os.open(dname, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise SafeDiagnosticError("Refusing symlinked or unreadable subdirectory during verification") from exc
            try:
                _visit(sub_fd, drel)
            finally:
                os.close(sub_fd)

    try:
        _visit(root_fd, "")
    finally:
        os.close(root_fd)
    return out_map


def canonical_envelope_core_bytes(items: List[Dict[str, Any]]) -> bytes:
    """Deterministic UTF-8 canonical JSON representation hashed into `envelope_sha256`."""
    core_items = [
        {
            "rel_path": str(it["rel_path"]),
            "sha256": str(it["sha256"]).lower(),
            "size_bytes": int(it["size_bytes"]),
        }
        for it in sorted(items, key=lambda x: str(x["rel_path"]))
    ]
    core_obj = {"schema_version": SEAL_SCHEMA_VERSION, "items": core_items}
    return json.dumps(core_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_evidence_path(
    target_path: Path,
    *,
    max_mb: int = 64,
    max_total_mb: int = MAX_SEAL_TOTAL_MB,
    tsa_url: str | None = None,
    ed25519_key_file: Path | None = None,
    include_offline_tsq: bool = True,
) -> Dict[str, Any]:
    """Create a tamper-evident read-only evidence chain envelope with dual pre/post-read SHA-256 verification."""
    if max_mb < 1:
        raise SafeDiagnosticError("--max-mb must be >= 1")
    eff_total_mb = max(int(max_total_mb), int(max_mb))
    max_file_bytes = int(max_mb) * 1024 * 1024
    max_total_bytes = eff_total_mb * 1024 * 1024

    try:
        st_root = os.lstat(target_path)
    except OSError as exc:
        raise SafeDiagnosticError("Evidence target path does not exist or is unreadable") from exc
    if stat.S_ISLNK(st_root.st_mode):
        raise SafeDiagnosticError("Refusing to seal symbolic link target")
    _ensure_valid_utf8_filename(target_path.name)

    started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if stat.S_ISREG(st_root.st_mode):
        target_kind = "file"
        pre_sha, post_sha, fsize, pre_mt, post_mt, inv = _dual_hash_regular_entry(
            str(target_path),
            max_file_bytes,
            dir_fd=None,
        )
        total_bytes = fsize
        all_invariant = inv
        items: List[Dict[str, Any]] = [
            {
                "rel_path": target_path.name,
                "size_bytes": fsize,
                "sha256": pre_sha,
                "pre_read_sha256": pre_sha,
                "post_read_sha256": post_sha,
                "read_only_invariant": inv,
                "mtime_utc": post_mt,
                "pre_read_mtime_utc": pre_mt,
            }
        ]
    elif stat.S_ISDIR(st_root.st_mode):
        target_kind = "directory"
        items, total_bytes, all_invariant = _seal_directory_dirfd(
            target_path,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        )
        if not items and tsa_url:
            raise SafeDiagnosticError("Refusing to request remote RFC 3161 timestamp for an empty directory")
    else:
        raise SafeDiagnosticError("Evidence target must be a regular file or directory")

    completed_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_bytes = canonical_envelope_core_bytes(items)
    envelope_sha256 = hashlib.sha256(core_bytes).hexdigest()

    rfc3161_block: Dict[str, Any] | None = None
    ed25519_block: Dict[str, Any] | None = None

    # Never timestamp or sign an unstable/mutated acquisition
    if all_invariant:
        if tsa_url:
            rfc3161_block = request_rfc3161_timestamp(envelope_sha256, tsa_url)
        elif include_offline_tsq:
            tsq_bytes, nonce = build_rfc3161_request(envelope_sha256, cert_req=True)
            rfc3161_block = {
                "mode": "offline_tsq_only",
                "tsa_url": None,
                "blind_hash_only_transmitted": False,
                "nonce": str(nonce),
                "tsq_sha256": hashlib.sha256(tsq_bytes).hexdigest(),
                "tsq_base64": base64.b64encode(tsq_bytes).decode("ascii"),
                "tsr_base64": None,
            }
        if ed25519_key_file is not None:
            ed25519_block = sign_canonical_bytes_ed25519(core_bytes, ed25519_key_file)

    return {
        "schema_version": SEAL_SCHEMA_VERSION,
        "tool_version": f"starshield-forensics/{__version__}",
        "epistemic_tier": "DERIVED",
        "epistemic_scope_note": EPISTEMIC_SEAL_NOTE,
        "target_kind": target_kind,
        "target_label": target_path.name,
        "sealed_started_utc": started_utc,
        "sealed_completed_utc": completed_utc,
        "file_count": len(items),
        "total_bytes": total_bytes,
        "read_only_invariance_verified": all_invariant,
        "envelope_sha256": envelope_sha256,
        "items": items,
        "rfc3161": rfc3161_block,
        "ed25519_signature": ed25519_block,
    }


def _is_safe_rel_path(val: Any) -> bool:
    if not isinstance(val, str) or not val or len(val) > 1024:
        return False
    try:
        val.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return False
    if val.startswith("/") or val.endswith("/") or "\\" in val or "\x00" in val:
        return False
    parts = val.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    if ":" in parts[0]:
        return False
    return True


def verify_evidence_seal(
    envelope: Dict[str, Any],
    *,
    target_path: Path | None = None,
    tsr_bytes: bytes | None = None,
    tsa_ca_file: Path | None = None,
    tsa_untrusted_chain_file: Path | None = None,
    allowed_signers_file: Path | None = None,
    signer_identity: str | None = None,
    max_mb: int = 64,
    max_total_mb: int = MAX_SEAL_TOTAL_MB,
) -> Dict[str, Any]:
    """Verify a `starshield-evidence-seal/v1` envelope against its root hash, live disk files, TSR, and Ed25519."""
    issues: List[str] = []

    def _add_issue(msg: str) -> None:
        if len(issues) < MAX_VERIFY_ISSUES:
            issues.append(msg)

    if not isinstance(envelope, dict) or envelope.get("schema_version") != SEAL_SCHEMA_VERSION:
        return {
            "schema_version": SEAL_SCHEMA_VERSION,
            "tool_version": f"starshield-forensics/{__version__}",
            "verified": False,
            "envelope_digest_verified": False,
            "issues": ["Invalid or unsupported evidence seal schema_version"],
        }

    raw_items = envelope.get("items")
    if not isinstance(raw_items, list):
        return {
            "schema_version": SEAL_SCHEMA_VERSION,
            "tool_version": f"starshield-forensics/{__version__}",
            "verified": False,
            "envelope_digest_verified": False,
            "issues": ["Evidence seal items field is missing or not a list"],
        }
    if len(raw_items) > MAX_SEAL_FILES:
        return {
            "schema_version": SEAL_SCHEMA_VERSION,
            "tool_version": f"starshield-forensics/{__version__}",
            "verified": False,
            "envelope_digest_verified": False,
            "issues": [f"Evidence seal items count exceeds safety cap ({MAX_SEAL_FILES})"],
        }

    eff_total_mb = max(int(max_total_mb), max(1, int(max_mb)))
    max_total_bytes = eff_total_mb * 1024 * 1024
    seen_rel_paths: set[str] = set()
    sum_item_bytes = 0

    for idx, it in enumerate(raw_items):
        if not isinstance(it, dict) or "rel_path" not in it or "sha256" not in it or "size_bytes" not in it:
            _add_issue(f"Malformed item at index {idx}")
            continue
        if not _is_safe_rel_path(it["rel_path"]):
            _add_issue(f"Unsafe rel_path at item index {idx}")
        else:
            rel_s = it["rel_path"]
            if rel_s in seen_rel_paths:
                _add_issue(f"Duplicate rel_path at item index {idx}")
            else:
                seen_rel_paths.add(rel_s)
        sha_s = str(it["sha256"]).lower()
        if not isinstance(it["sha256"], str) or not _SHA256_HEX_RE.match(sha_s):
            _add_issue(f"Invalid SHA-256 hex at item index {idx}")
        if not isinstance(it["size_bytes"], int) or isinstance(it["size_bytes"], bool) or it["size_bytes"] < 0:
            _add_issue(f"Invalid size_bytes at item index {idx}")
        else:
            sum_item_bytes += it["size_bytes"]
        if it.get("read_only_invariant") is False:
            _add_issue(f"Recorded pre/post acquisition invariance was false at item index {idx}")
        for aux_hash_key in ("pre_read_sha256", "post_read_sha256"):
            if aux_hash_key in it and it[aux_hash_key] is not None:
                aux_v = str(it[aux_hash_key]).lower()
                if not isinstance(it[aux_hash_key], str) or not _SHA256_HEX_RE.match(aux_v) or not hmac.compare_digest(aux_v, sha_s):
                    _add_issue(f"Inconsistent {aux_hash_key} at item index {idx}")

    if sum_item_bytes > max_total_bytes:
        _add_issue("Declared aggregate item size exceeds total verification safety bound")

    # Cross-check top-level envelope metadata fields safely
    recorded_total_bytes: int | None = None
    if "total_bytes" in envelope and envelope["total_bytes"] is not None:
        tb_raw = envelope["total_bytes"]
        if not isinstance(tb_raw, int) or isinstance(tb_raw, bool) or tb_raw < 0:
            _add_issue("Invalid envelope total_bytes metadata field")
        else:
            recorded_total_bytes = tb_raw
            if not issues and tb_raw != sum_item_bytes:
                _add_issue("Envelope total_bytes does not match sum of item sizes")
    else:
        recorded_total_bytes = sum_item_bytes

    if "file_count" in envelope and envelope["file_count"] is not None:
        fc_raw = envelope["file_count"]
        if not isinstance(fc_raw, int) or isinstance(fc_raw, bool) or fc_raw != len(raw_items):
            _add_issue("Envelope file_count does not match items length")

    if envelope.get("read_only_invariance_verified") is False:
        _add_issue("Envelope read_only_invariance_verified is false")

    recomputed_core = b""
    recomputed_sha = ""
    digest_ok = False
    if not issues:
        recomputed_core = canonical_envelope_core_bytes(raw_items)
        recomputed_sha = hashlib.sha256(recomputed_core).hexdigest()
        claimed_sha = str(envelope.get("envelope_sha256") or "").strip().lower()
        digest_ok = bool(_SHA256_HEX_RE.match(claimed_sha)) and hmac.compare_digest(recomputed_sha, claimed_sha)
        if not digest_ok:
            _add_issue("Recomputed envelope_sha256 does not match recorded envelope_sha256")

    # Optional disk verification against live target_path (strictly bounded & pinned dir_fd)
    disk_checked = False
    disk_verified: bool | None = None
    disk_mismatches: List[Dict[str, Any]] = []
    if target_path is not None and digest_ok:
        disk_checked = True
        max_file_bytes = max(1, int(max_mb)) * 1024 * 1024
        try:
            st_t = os.lstat(target_path)
            if stat.S_ISLNK(st_t.st_mode):
                raise SafeDiagnosticError("Refusing symbolic-link verification target")
            if stat.S_ISREG(st_t.st_mode):
                _ensure_valid_utf8_filename(target_path.name)
                fd = _open_regular_nofollow_fd(str(target_path), dir_fd=None)
                try:
                    cur_sha, cur_sz, _, _, _, _, _ = _hash_open_fd(fd, max_file_bytes)
                finally:
                    os.close(fd)
                live_map: Dict[str, Tuple[str, int]] = {target_path.name: (cur_sha, cur_sz)}
            elif stat.S_ISDIR(st_t.st_mode):
                live_map = _hash_directory_dirfd_once(
                    target_path,
                    max_file_bytes=max_file_bytes,
                    max_total_bytes=max_total_bytes,
                )
            else:
                raise SafeDiagnosticError("Verification target must be a regular file or directory")

            expected_map = {str(it["rel_path"]): it for it in raw_items}
            for rel, exp_it in sorted(expected_map.items()):
                if rel not in live_map:
                    if len(disk_mismatches) < MAX_VERIFY_ISSUES:
                        disk_mismatches.append({"rel_path": rel, "reason": "missing_on_disk"})
                    continue
                cur_sha, cur_size = live_map[rel]
                if cur_size != int(exp_it["size_bytes"]) or not hmac.compare_digest(cur_sha, str(exp_it["sha256"]).lower()):
                    if len(disk_mismatches) < MAX_VERIFY_ISSUES:
                        disk_mismatches.append(
                            {
                                "rel_path": rel,
                                "reason": "digest_or_size_mismatch",
                                "expected_sha256": str(exp_it["sha256"]).lower(),
                                "observed_sha256": cur_sha,
                            }
                        )
            for rel in sorted(set(live_map.keys()) - set(expected_map.keys())):
                if len(disk_mismatches) < MAX_VERIFY_ISSUES:
                    disk_mismatches.append({"rel_path": rel, "reason": "unexpected_extra_file"})
            disk_verified = len(disk_mismatches) == 0
            if not disk_verified:
                _add_issue(f"Live target verification found {len(disk_mismatches)} mismatch(es)")
        except SafeDiagnosticError as exc:
            disk_verified = False
            _add_issue(f"Live target check error: {str(exc)[:160]}")
        except (OSError, ValueError):
            disk_verified = False
            _add_issue("Live target check error: target path missing, unreadable, or invalid")

    # Optional RFC 3161 TSR verification (external bytes or embedded tsr_base64) — strictly fail-closed on CMS flags
    if tsa_untrusted_chain_file is not None and tsa_ca_file is None:
        _add_issue("--tsa-untrusted-chain requires --tsa-ca-file")
    if signer_identity is not None and allowed_signers_file is None:
        _add_issue("--signer-identity requires --allowed-signers")

    rfc_block = envelope.get("rfc3161") if isinstance(envelope.get("rfc3161"), dict) else None
    effective_tsr: bytes | None = tsr_bytes
    expected_nonce: int | None = None
    if rfc_block is not None and rfc_block.get("nonce") is not None:
        try:
            expected_nonce = int(str(rfc_block["nonce"]))
        except ValueError:
            _add_issue("Recorded RFC 3161 nonce is not a valid integer")
    if effective_tsr is None and rfc_block is not None and rfc_block.get("tsr_base64"):
        raw_b64 = rfc_block["tsr_base64"]
        if not isinstance(raw_b64, str) or len(raw_b64) > (MAX_TSR_BYTES * 4 // 3) + 16:
            _add_issue("Embedded rfc3161.tsr_base64 exceeds maximum RFC 3161 size bound")
        else:
            try:
                effective_tsr = base64.b64decode(raw_b64, validate=True)
            except (ValueError, TypeError):
                _add_issue("Embedded rfc3161.tsr_base64 is malformed base64")

    rfc_result: Dict[str, Any] | None = None
    cms_requested = tsa_ca_file is not None or tsa_untrusted_chain_file is not None
    if effective_tsr is not None and recomputed_sha:
        # Always enforce expected_nonce whenever envelope recorded a nonce (prevents external nonce-stripping!)
        rfc_result = parse_rfc3161_timestamp_response(
            effective_tsr,
            expected_sha256=recomputed_sha,
            expected_nonce=expected_nonce,
        )
        if not rfc_result["imprint_binding_verified"]:
            _add_issue("RFC 3161 timestamp response failed SHA-256 imprint or nonce binding verification")
        if tsa_ca_file is not None:
            if not rfc_result["imprint_binding_verified"]:
                rfc_result["cms_signature_verified"] = False
                rfc_result["cms_verification_note"] = "Skipped OpenSSL CMS verify because Layer-1 imprint/nonce binding failed"
                _add_issue("OpenSSL RFC 3161 X.509 CMS certificate-chain verification failed")
            else:
                cms_ok, cms_detail = verify_rfc3161_openssl_cms(
                    effective_tsr,
                    recomputed_sha,
                    tsa_ca_file,
                    untrusted_chain_file=tsa_untrusted_chain_file,
                )
                rfc_result["cms_signature_verified"] = cms_ok
                rfc_result["cms_verification_note"] = cms_detail
                if not cms_ok:
                    _add_issue("OpenSSL RFC 3161 X.509 CMS certificate-chain verification failed")
    elif cms_requested:
        _add_issue("CMS X.509 verification requested (--tsa-ca-file) but envelope contains no RFC 3161 timestamp token")

    # Optional OpenSSH Ed25519 verification
    ed_sig = envelope.get("ed25519_signature") if isinstance(envelope.get("ed25519_signature"), dict) else None
    ed_verified: bool | None = None
    ed_detail: str | None = None
    if allowed_signers_file is not None:
        if not recomputed_core:
            ed_verified = False
            ed_detail = "Skipped Ed25519 verification because canonical envelope core failed validation"
            _add_issue(ed_detail)
        elif ed_sig is None or not ed_sig.get("signature_armored"):
            ed_verified = False
            ed_detail = "Envelope contains no embedded ed25519_signature"
            _add_issue(ed_detail)
        elif not signer_identity:
            ed_verified = False
            ed_detail = "--signer-identity is required when verifying --allowed-signers"
            _add_issue(ed_detail)
        else:
            ed_verified, ed_detail = verify_canonical_bytes_ed25519(
                recomputed_core,
                str(ed_sig["signature_armored"]),
                allowed_signers_file,
                signer_identity,
            )
            if not ed_verified:
                _add_issue("Ed25519 SSHSIG verification failed")

    verified = (
        digest_ok
        and len(issues) == 0
        and (disk_verified is not False)
        and (rfc_result is None or bool(rfc_result.get("imprint_binding_verified")))
        and (not cms_requested or (rfc_result is not None and rfc_result.get("cms_signature_verified") is True))
        and (ed_verified is not False)
    )

    return {
        "schema_version": SEAL_SCHEMA_VERSION,
        "tool_version": f"starshield-forensics/{__version__}",
        "epistemic_tier": "DERIVED",
        "epistemic_scope_note": EPISTEMIC_SEAL_NOTE,
        "verified": verified,
        "envelope_digest_verified": digest_ok,
        "envelope_sha256": recomputed_sha or None,
        "file_count": len(raw_items),
        "total_bytes": recorded_total_bytes,
        "read_only_invariance_recorded": bool(envelope.get("read_only_invariance_verified")),
        "disk_checked": disk_checked,
        "disk_verified": disk_verified,
        "disk_mismatches": disk_mismatches,
        "rfc3161_verification": rfc_result,
        "ed25519_signature_present": ed_sig is not None,
        "ed25519_signature_verified": ed_verified,
        "ed25519_verification_detail": ed_detail,
        "issues": issues,
    }


def _hmac_path_token(raw_path: str, salt: bytes) -> str:
    mac = hmac.new(salt, raw_path.encode("utf-8", errors="surrogateescape"), get_active_hmac_callable()).hexdigest()[:12]
    return f"[REDACTED_PATH_HMAC:{mac}]"


def _redact_rfc_verification_dict(ver: Dict[str, Any]) -> None:
    if ver.get("message_imprint_sha256") is not None:
        ver["message_imprint_sha256"] = "[OMITTED_IN_MASKED_MODE]"
    if ver.get("serial_number_hex") is not None:
        ver["serial_number_hex"] = "[REDACTED_SERIAL]"
    if ver.get("nonce") is not None:
        ver["nonce"] = "[OMITTED_IN_MASKED_MODE]"
    if isinstance(ver.get("status_strings"), list) and ver["status_strings"]:
        ver["status_strings"] = ["[REDACTED_TSA_STATUS_STRING]"] * len(ver["status_strings"])
    if ver.get("cms_signature_verified") is not None and ver.get("cms_verification_note") is not None:
        ver["cms_verification_note"] = "[REDACTED_OPENSSL_DETAIL]"


def apply_seal_redaction(
    report: Dict[str, Any],
    *,
    redact: bool = True,
    salt: bytes | None = None,
) -> Dict[str, Any]:
    """Return a deep-copied seal/verify report masking paths, hashes, sizes, subprocess text, and TSA prose."""
    out = copy.deepcopy(report)
    if not redact:
        return out
    use_salt = DEFAULT_EPHEMERAL_SALT if salt is None else salt
    out["redacted_display_view"] = True

    if "target_label" in out and out["target_label"] is not None:
        out["target_label"] = _hmac_path_token(str(out["target_label"]), use_salt)
    if "envelope_sha256" in out and out["envelope_sha256"] is not None:
        out["envelope_sha256"] = "[OMITTED_IN_MASKED_MODE]"
    if "total_bytes" in out:
        out["total_bytes"] = None
    for ts_k in ("sealed_started_utc", "sealed_completed_utc"):
        if ts_k in out and out[ts_k] is not None:
            out[ts_k] = "[REDACTED_UTC_TIMESTAMP]"

    for it in out.get("items", []):
        if isinstance(it, dict):
            if "rel_path" in it:
                it["rel_path"] = _hmac_path_token(str(it["rel_path"]), use_salt)
            if "size_bytes" in it:
                it["size_bytes"] = None
            for hk in ("sha256", "pre_read_sha256", "post_read_sha256"):
                if hk in it and it[hk] is not None:
                    it[hk] = "[OMITTED_IN_MASKED_MODE]"
            if "mtime_utc" in it:
                it["mtime_utc"] = "[REDACTED_LOCAL_MTIME]"
            if "pre_read_mtime_utc" in it:
                it["pre_read_mtime_utc"] = "[REDACTED_LOCAL_MTIME]"

    for mm in out.get("disk_mismatches", []):
        if isinstance(mm, dict):
            if "rel_path" in mm:
                mm["rel_path"] = _hmac_path_token(str(mm["rel_path"]), use_salt)
            for hk in ("expected_sha256", "observed_sha256"):
                if hk in mm and mm[hk] is not None:
                    mm[hk] = "[OMITTED_IN_MASKED_MODE]"

    preset_urls = set(TSA_PRESETS.values())
    rfc_blk = out.get("rfc3161")
    if isinstance(rfc_blk, dict):
        if rfc_blk.get("tsa_url") and str(rfc_blk["tsa_url"]) not in preset_urls:
            rfc_blk["tsa_url"] = _hmac_path_token(str(rfc_blk["tsa_url"]), use_salt)
        for omit_k in ("tsq_sha256", "tsr_sha256", "tsq_base64", "tsr_base64", "nonce"):
            if omit_k in rfc_blk and rfc_blk[omit_k] is not None:
                rfc_blk[omit_k] = "[OMITTED_IN_MASKED_MODE]"
        if isinstance(rfc_blk.get("verification"), dict):
            _redact_rfc_verification_dict(rfc_blk["verification"])

    rfc_ver = out.get("rfc3161_verification")
    if isinstance(rfc_ver, dict):
        _redact_rfc_verification_dict(rfc_ver)

    ed_sig = out.get("ed25519_signature")
    if isinstance(ed_sig, dict):
        for omit_k in ("signature_armored", "signature_sha256"):
            if omit_k in ed_sig and ed_sig[omit_k] is not None:
                ed_sig[omit_k] = "[OMITTED_IN_MASKED_MODE]"

    if out.get("ed25519_verification_detail") is not None:
        out["ed25519_verification_detail"] = "[REDACTED_VERIFICATION_DETAIL]"

    return out
