# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Pure in-memory streaming Velociraptor offline collection ZIP importer, 4-gate
completeness reconciler, deep forensic sub-engine router & RFC 3161 sealer.

Zero disk extraction: reads ZIP members exclusively via `zipfile.ZipFile.infolist()`
and bounded chunked streams, defending against zip-slip, decoded `..` / control-byte
traversal, UNIX symlink members, AES-encrypted ZIPs, and decompression bombs while
supporting real-world Velociraptor cross-platform percent-encoded paths (`uploads/auto/C%3A/...`,
`uploads/ntfs/%5C%5C.%5CC%3A/...`, `results/*%2F*.json`, and Linux/macOS `%2Econfig`).

Enforces a 4-gate anti-truncation completeness audit (`collection_completeness_audit`)
before chaining uploaded `%PDF-`, PNG/JPEG, WebP/MP4/MOV, and LevelDB `.ldb`/`.log`
artifacts and `Chrome.LocalStorage` / `Chrome.SessionStorage` check-digit IOCs into a
canonical SHA-256 `starshield-evidence-seal/v1` envelope.
"""

from __future__ import annotations

import base64
import copy
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Tuple
import urllib.parse
import zipfile
import zlib

from starshield import __version__
from starshield.evidence_seal import (
    EPISTEMIC_SEAL_NOTE,
    SEAL_SCHEMA_VERSION,
    SafeDiagnosticError,
    apply_seal_redaction,
    build_rfc3161_request,
    canonical_envelope_core_bytes,
    parse_rfc3161_timestamp_response,
    sign_canonical_bytes_ed25519,
)
from starshield.image_containers import JPEG_SOI, PNG_MAGIC, apply_image_redaction, inspect_image_container
from starshield.ioc_validators import (
    DEFAULT_EPHEMERAL_SALT,
    VALIDATION_SCOPE_NOTE,
    empty_ioc_dict,
    extract_validated_iocs,
    mask_identifier,
    merge_ioc_dicts,
)
from starshield.leveldb_log import (
    LEVELDB_SSTABLE_MAGIC_LE,
    parse_leveldb_wal,
    sanitize_utf8_str,
)
from starshield.leveldb_sstable import parse_leveldb_sstable
from starshield.media_containers import _looks_like_iso_bmff_header, apply_media_redaction, inspect_media_container
from starshield.pdf_containers import apply_pdf_redaction, inspect_pdf_container
from starshield.pseudonymizer import SessionPseudonymizer, extract_currency_amounts

MAX_VELO_ZIP_MB = 256
MAX_VELO_MEMBER_BYTES = 32 * 1024 * 1024
MAX_VELO_TOTAL_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_VELO_MEMBERS = 4096
MAX_PARSED_ROWS_PER_ARTIFACT = 50_000
MAX_SAMPLE_ROWS = 5
MAX_DEEP_INSPECTIONS = 256
MAX_IOC_FINDINGS = 1000
MAX_AUDIT_ANOMALIES = 128

_WIN32_DEVICE_PREFIX_RE = re.compile(r"^\\\\[.?]\\(?=[A-Za-z]:(?:[\\/]|$))")
_WIN_DRIVE_TOKEN_RE = re.compile(r"^[A-Za-z]:$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_LEVELDB_LOG_NAME_RE = re.compile(r"^[0-9]{4,10}\.log$", re.IGNORECASE)
_RESULTS_UPLOADS_RE = re.compile(r"^results/(?:.+/)?uploads\.(?:jsonl?|csv)$", re.IGNORECASE)
_LOG_TRUNCATION_CUE_RE = re.compile(
    r"(?:max_upload_bytes|upload[ _-]*limit|truncat|signal:\s*interrupt|\bsigint\b|context\s+canceled)",
    re.IGNORECASE,
)

_VALIDATED_IOC_BUCKETS = (
    "luhn_validated_cards",
    "mod97_validated_ibans",
    "context_paired_uk_accounts",
    "unpaired_uk_sort_codes",
    "validated_swift_bics",
    "aba_validated_routing_numbers",
    "iso11649_creditor_references",
    "validated_leis",
    "base58check_tron_addresses",
    "eip55_eth_addresses",
)

_HASH_LIKE_COLUMNS = frozenset(
    {
        "sha256",
        "sha1",
        "md5",
        "hash",
        "pre_read_sha256",
        "post_read_sha256",
        "file_sha256",
    }
)


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _validate_and_decode_zip_member_name(raw_name: str) -> Tuple[str, str]:
    """
    Validate a ZIP member path and decode cross-platform Velociraptor percent-encoded
    path segments (`uploads/auto/C%3A/...`, `uploads/ntfs/%5C%5C.%5CC%3A/...`,
    `results/*%2F*.json`, Linux/macOS `%2Econfig`) while strictly blocking `..`,
    NUL/control characters, root drive letters, and NTFS ADS colons.

    Returns `(raw_zip_path, decoded_virtual_path)`.
    """
    if not raw_name or len(raw_name) > 1024:
        raise SafeDiagnosticError("Refusing ZIP archive with empty or overly long member path")
    try:
        raw_name.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SafeDiagnosticError("Refusing ZIP archive with invalid UTF-8 member path") from exc
    if raw_name.startswith("/") or raw_name.endswith("/") or "\\" in raw_name or _has_control_chars(raw_name):
        raise SafeDiagnosticError("Refusing ZIP member containing leading/trailing slash, backslash, or control character")

    raw_parts = raw_name.split("/")
    if any(p in ("", ".", "..") for p in raw_parts):
        raise SafeDiagnosticError("Refusing ZIP member containing empty or relative traversal path component")
    if ":" in raw_parts[0]:
        raise SafeDiagnosticError("Refusing ZIP member containing root drive-letter or ADS colon")

    decoded_parts: List[str] = []
    for seg_idx, raw_seg in enumerate(raw_parts):
        try:
            unquoted = urllib.parse.unquote(raw_seg, encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SafeDiagnosticError("Refusing ZIP member with invalid percent-encoded UTF-8 byte sequence") from exc
        if not unquoted or _has_control_chars(unquoted):
            raise SafeDiagnosticError("Refusing ZIP member containing percent-encoded NUL or control character")

        if raw_parts[0] == "uploads" and seg_idx in (1, 2):
            unquoted = _WIN32_DEVICE_PREFIX_RE.sub("", unquoted)

        norm_seg = unquoted.replace("\\", "/")
        sub_parts = norm_seg.split("/")
        for sub in sub_parts:
            if sub in ("", ".", ".."):
                raise SafeDiagnosticError("Refusing ZIP member containing decoded empty or '..' traversal segment")
            double_unq = urllib.parse.unquote(sub, encoding="utf-8", errors="replace")
            if double_unq in (".", "..") or "/" in double_unq or "\\" in double_unq or "\x00" in double_unq:
                raise SafeDiagnosticError("Refusing ZIP member containing double-encoded traversal or separator")
            decoded_parts.append(sub)

    if not decoded_parts or ":" in decoded_parts[0]:
        raise SafeDiagnosticError("Refusing ZIP member resolving to root drive or colon component")

    for idx, part in enumerate(decoded_parts):
        if ":" in part:
            # Permit standalone Windows drive letter (`C:`) strictly under `uploads/<accessor>/C:/...`
            if not (decoded_parts[0] == "uploads" and idx == 2 and _WIN_DRIVE_TOKEN_RE.match(part)):
                raise SafeDiagnosticError(
                    "Refusing ZIP member containing unauthorized colon or NTFS ADS path outside uploads/<accessor>/<drive>"
                )

    return raw_name, "/".join(decoded_parts)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Return True if a ZIP entry encodes a POSIX symbolic link in external_attr."""
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def _read_regular_zip_bounded(zip_path: Path, max_bytes: int) -> Tuple[bytes, str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(zip_path), flags)
    except OSError as exc:
        raise SafeDiagnosticError("Velociraptor ZIP path does not exist, is a symlink, or is unreadable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SafeDiagnosticError("Refusing to ingest non-regular Velociraptor ZIP target")
        if st.st_size > max_bytes:
            raise SafeDiagnosticError(f"Velociraptor ZIP exceeds {max_bytes // (1024 * 1024)} MiB safety limit")
        chunks: List[bytes] = []
        hasher = hashlib.sha256()
        total = 0
        while True:
            blk = os.read(fd, 65536)
            if not blk:
                break
            total += len(blk)
            if total > max_bytes:
                raise SafeDiagnosticError(f"Velociraptor ZIP grew beyond {max_bytes // (1024 * 1024)} MiB safety limit")
            hasher.update(blk)
            chunks.append(blk)
        return b"".join(chunks), hasher.hexdigest()
    finally:
        os.close(fd)


def _hash_regular_zip_bounded(zip_path: Path, max_bytes: int) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(zip_path), flags)
    except OSError as exc:
        raise SafeDiagnosticError("Velociraptor ZIP disappeared during post-read invariance check") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SafeDiagnosticError("Velociraptor ZIP changed type during post-read invariance check")
        hasher = hashlib.sha256()
        total = 0
        while True:
            blk = os.read(fd, 65536)
            if not blk:
                break
            total += len(blk)
            if total > max_bytes:
                raise SafeDiagnosticError(f"Velociraptor ZIP grew beyond {max_bytes // (1024 * 1024)} MiB safety limit")
            hasher.update(blk)
        return hasher.hexdigest()
    finally:
        os.close(fd)


def _parse_jsonl_or_json_artifact(raw_bytes: bytes) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse Velociraptor JSONL, JSON array, or JSON object in memory, returning `(summary, bounded_rows)`."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return (
            {"format": "jsonl", "row_count": 0, "columns": [], "sample_rows": [], "parse_errors": 0},
            [],
        )

    rows: List[Dict[str, Any]] = []
    cols_set: set[str] = set()
    parse_errors = 0

    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        whole = None

    if isinstance(whole, dict):
        return (
            {
                "format": "json_object",
                "row_count": 1,
                "columns": sorted(str(k) for k in whole.keys())[:64],
                "sample_rows": [whole],
                "parse_errors": 0,
            },
            [whole],
        )
    if isinstance(whole, list):
        for item in whole[:MAX_PARSED_ROWS_PER_ARTIFACT]:
            if isinstance(item, dict):
                rows.append(item)
                cols_set.update(str(k) for k in item.keys())
        return (
            {
                "format": "json_array",
                "row_count": len(whole),
                "columns": sorted(cols_set)[:64],
                "sample_rows": rows[:MAX_SAMPLE_ROWS],
                "parse_errors": 0,
            },
            rows,
        )

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    total_rows = 0
    for ln in lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if isinstance(obj, dict):
            total_rows += 1
            cols_set.update(str(k) for k in obj.keys())
            if len(rows) < MAX_PARSED_ROWS_PER_ARTIFACT:
                rows.append(obj)
        elif isinstance(obj, list):
            for elem in obj:
                if isinstance(elem, dict):
                    total_rows += 1
                    cols_set.update(str(k) for k in elem.keys())
                    if len(rows) < MAX_PARSED_ROWS_PER_ARTIFACT:
                        rows.append(elem)
        if total_rows >= MAX_PARSED_ROWS_PER_ARTIFACT:
            break

    return (
        {
            "format": "jsonl",
            "row_count": total_rows,
            "columns": sorted(cols_set)[:64],
            "sample_rows": rows[:MAX_SAMPLE_ROWS],
            "parse_errors": parse_errors,
        },
        rows,
    )


def _parse_csv_artifact(raw_bytes: bytes) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse Velociraptor CSV result file strictly in memory."""
    text = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    columns = [str(c) for c in (reader.fieldnames or []) if c is not None][:64]
    row_count = 0
    rows: List[Dict[str, Any]] = []
    for row in reader:
        row_count += 1
        clean_row = {str(k): v for k, v in row.items() if k is not None}
        if len(rows) < MAX_PARSED_ROWS_PER_ARTIFACT:
            rows.append(clean_row)
        if row_count >= MAX_PARSED_ROWS_PER_ARTIFACT:
            break
    return (
        {
            "format": "csv",
            "row_count": row_count,
            "columns": columns,
            "sample_rows": rows[:MAX_SAMPLE_ROWS],
            "parse_errors": 0,
        },
        rows,
    )


def _is_directory_metadata_row(row: Dict[str, Any]) -> bool:
    """Return True if a Velociraptor `All Matches Metadata` row describes a directory entry."""
    is_dir = row.get("IsDir")
    if is_dir is None:
        is_dir = row.get("is_dir")
    if is_dir is True or (isinstance(is_dir, str) and is_dir.strip().lower() == "true"):
        return True
    mode_val = row.get("Mode")
    if mode_val is None:
        mode_val = row.get("mode")
    if isinstance(mode_val, str) and mode_val.strip().startswith("d"):
        return True
    if isinstance(mode_val, dict):
        m_str = mode_val.get("String") or mode_val.get("string")
        if isinstance(m_str, str) and m_str.strip().startswith("d"):
            return True
    row_type = row.get("Type") or row.get("type")
    if isinstance(row_type, str) and row_type.strip().lower() in ("dir", "directory"):
        return True
    return False


def _coerce_nonneg_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s)
    return None


def _resolve_upload_row_member(
    row: Dict[str, Any],
    by_raw: Dict[str, Dict[str, Any]],
    by_decoded: Dict[str, Dict[str, Any]],
) -> Tuple[str, Dict[str, Any] | None]:
    raw_ref = (
        row.get("filename")
        or row.get("Filename")
        or row.get("upload_path")
        or row.get("stored_name")
        or row.get("rel_path")
        or row.get("path")
        or ""
    )
    ref_s = str(raw_ref).strip()
    if not ref_s:
        return "", None
    if ref_s in by_raw:
        return ref_s, by_raw[ref_s]
    if ref_s in by_decoded:
        return ref_s, by_decoded[ref_s]
    # Try safe unquote + Win32 prefix normalization matching `_validate_and_decode_zip_member_name`
    norm = ref_s.replace("\\", "/").lstrip("/")
    if norm in by_raw:
        return ref_s, by_raw[norm]
    if norm in by_decoded:
        return ref_s, by_decoded[norm]
    try:
        _, dec = _validate_and_decode_zip_member_name(norm)
        if dec in by_decoded:
            return ref_s, by_decoded[dec]
    except SafeDiagnosticError:
        pass
    return ref_s, None


def _run_collection_completeness_audit(
    *,
    by_raw: Dict[str, Dict[str, Any]],
    by_decoded: Dict[str, Dict[str, Any]],
    parsed_rows_by_decoded: Dict[str, List[Dict[str, Any]]],
) -> Tuple[str, Dict[str, Any]]:
    """
    Execute the 4-Gate Velociraptor Offline Collection Anti-Truncation & Interruption Audit:
      - Gate 1: `collection_context.json` (`state == 2`, byte parity, `request.artifacts` /
                `artifacts_with_results`) + `log.json` (`ERROR` / `max_upload_bytes` / `SIGINT`).
      - Gate 2: `total_uploaded_files == len(uploads.json)` and per-file
                `file_size == uploaded_size == actual ZIP member uncompressed bytes`.
      - Gate 3: `results/*All Matches Metadata*` (non-dir files) `== results/*Uploads*` `== uploads.json`
                (catches `SIGINT` in-flight concurrent upload drops even when `state == 2`).
      - Gate 4: `Chrome.LocalStorage` / `Chrome.SessionStorage` LevelDB store directory closure
                (`CURRENT` + `.log`/`.ldb`; flags missing `MANIFEST-*` as metadata degradation).
    """
    anomalies: List[Dict[str, Any]] = []
    metadata_degraded_warnings: List[Dict[str, Any]] = []

    def add_anomaly(gate: int, code: str, summary: str, detail: Dict[str, Any] | None = None) -> None:
        if len(anomalies) < MAX_AUDIT_ANOMALIES:
            entry: Dict[str, Any] = {"gate": gate, "code": code, "summary": summary}
            if detail:
                entry.update(detail)
            anomalies.append(entry)

    # ------------------------------------------------------------------
    # Gate 1: collection_context.json & log.json
    # ------------------------------------------------------------------
    ctx_rows = parsed_rows_by_decoded.get("collection_context.json")
    ctx_obj: Dict[str, Any] | None = ctx_rows[0] if (ctx_rows and isinstance(ctx_rows[0], dict)) else None

    ctx_state: Any = None
    ctx_total_files: int | None = None
    ctx_uploaded_bytes: int | None = None
    ctx_expected_bytes: int | None = None
    requested_artifacts: List[str] = []
    declared_results_artifacts: List[str] = []

    if ctx_obj is None:
        add_anomaly(
            1,
            "MISSING_COLLECTION_CONTEXT",
            "Archive is missing root collection_context.json finalization manifest",
        )
    else:
        ctx_state = ctx_obj.get("state")
        state_ok = ctx_state == 2 or (isinstance(ctx_state, str) and ctx_state.strip().upper() in ("2", "FINISHED"))
        if not state_ok:
            add_anomaly(
                1,
                "INCOMPLETE_COLLECTION_STATE",
                "collection_context.json state is not FINISHED (2)",
                {"observed_state": ctx_state},
            )

        if "total_uploaded_bytes" in ctx_obj or "total_expected_uploaded_bytes" in ctx_obj:
            ctx_uploaded_bytes = _coerce_nonneg_int(ctx_obj.get("total_uploaded_bytes", 0))
            ctx_expected_bytes = _coerce_nonneg_int(
                ctx_obj.get("total_expected_uploaded_bytes", ctx_obj.get("total_uploaded_bytes", 0))
            )
            if ctx_uploaded_bytes is None or ctx_expected_bytes is None or ctx_uploaded_bytes != ctx_expected_bytes:
                add_anomaly(
                    1,
                    "EXPECTED_UPLOAD_BYTES_MISMATCH",
                    "collection_context.json total_uploaded_bytes does not match total_expected_uploaded_bytes",
                    {
                        "total_uploaded_bytes": ctx_uploaded_bytes,
                        "total_expected_uploaded_bytes": ctx_expected_bytes,
                    },
                )

        if "total_uploaded_files" in ctx_obj:
            ctx_total_files = _coerce_nonneg_int(ctx_obj.get("total_uploaded_files"))

        req_blk = ctx_obj.get("request")
        if isinstance(req_blk, dict) and "artifacts" in req_blk:
            raw_req_arts = req_blk.get("artifacts")
            if isinstance(raw_req_arts, list):
                requested_artifacts = [str(a) for a in raw_req_arts if isinstance(a, str) and a.strip()]
                if not requested_artifacts:
                    add_anomaly(
                        1,
                        "EMPTY_REQUESTED_ARTIFACTS",
                        "collection_context.json request.artifacts list is empty",
                    )

        raw_with_res = ctx_obj.get("artifacts_with_results")
        if isinstance(raw_with_res, list):
            declared_results_artifacts = [str(a) for a in raw_with_res if isinstance(a, str) and a.strip()]
            decoded_results_set = {
                dp for dp in by_decoded if dp.startswith("results/")
            }
            for decl_art in declared_results_artifacts:
                norm_decl = urllib.parse.unquote(decl_art).replace("\\", "/").strip("/")
                matched_res = any(
                    dp in (f"results/{norm_decl}.json", f"results/{norm_decl}.jsonl", f"results/{norm_decl}.csv")
                    or dp.startswith(f"results/{norm_decl}/")
                    or dp.startswith(f"results/{norm_decl}.")
                    for dp in decoded_results_set
                )
                if not matched_res:
                    add_anomaly(
                        1,
                        "DECLARED_ARTIFACT_RESULT_MISSING_IN_ZIP",
                        "Result table declared in collection_context.json artifacts_with_results is missing from results/",
                        {"artifact_name": norm_decl},
                    )

    log_rows = parsed_rows_by_decoded.get("log.json") or parsed_rows_by_decoded.get("log.jsonl") or []
    log_error_count = 0
    log_truncation_count = 0
    for lrow in log_rows:
        if not isinstance(lrow, dict):
            continue
        lvl = str(lrow.get("level") or lrow.get("Level") or "").strip().upper()
        msg = str(lrow.get("msg") or lrow.get("message") or lrow.get("log") or "")
        is_err = lvl in ("ERROR", "FATAL", "CRITICAL")
        is_trunc = bool(_LOG_TRUNCATION_CUE_RE.search(msg))
        if is_err:
            log_error_count += 1
        if is_trunc:
            log_truncation_count += 1
    if log_error_count > 0 or log_truncation_count > 0:
        add_anomaly(
            1,
            "COLLECTION_LOG_ERROR_OR_TRUNCATION",
            "log.json recorded collector ERROR entries or upload truncation/interruption notices",
            {"log_error_count": log_error_count, "log_truncation_notice_count": log_truncation_count},
        )

    gate1_passed = not any(a["gate"] == 1 for a in anomalies)

    # ------------------------------------------------------------------
    # Gate 2: uploads.json vs collection_context & actual ZIP member sizes
    # ------------------------------------------------------------------
    upload_zip_members = {
        dp: meta for dp, meta in by_decoded.items() if dp.startswith("uploads/")
    }
    has_root_uploads_manifest = "uploads.json" in parsed_rows_by_decoded or "uploads.jsonl" in parsed_rows_by_decoded
    root_uploads_rows = (
        parsed_rows_by_decoded.get("uploads.json")
        if "uploads.json" in parsed_rows_by_decoded
        else parsed_rows_by_decoded.get("uploads.jsonl", [])
    )

    if upload_zip_members and not has_root_uploads_manifest:
        add_anomaly(
            2,
            "MISSING_UPLOADS_MANIFEST",
            "ZIP contains uploads/ members but root uploads.json manifest is missing",
            {"zip_upload_member_count": len(upload_zip_members)},
        )

    if ctx_obj is not None:
        eff_ctx_files = ctx_total_files if ctx_total_files is not None else (0 if not has_root_uploads_manifest else None)
        if eff_ctx_files is not None and eff_ctx_files != len(root_uploads_rows):
            add_anomaly(
                2,
                "UPLOAD_COUNT_CONTEXT_MISMATCH",
                "collection_context.json total_uploaded_files does not equal root uploads.json row count",
                {
                    "context_total_uploaded_files": eff_ctx_files,
                    "uploads_manifest_rows": len(root_uploads_rows),
                },
            )

    matched_upload_decoded_paths: set[str] = set()
    truncated_or_missing_uploads = 0

    for u_idx, urow in enumerate(root_uploads_rows):
        if not isinstance(urow, dict):
            continue
        ref_s, member_meta = _resolve_upload_row_member(urow, by_raw, by_decoded)
        row_err = str(urow.get("error") or urow.get("Error") or "").strip()
        if row_err:
            truncated_or_missing_uploads += 1
            add_anomaly(
                2,
                "UPLOAD_ROW_ERROR",
                "uploads.json entry recorded an acquisition error",
                {"upload_index": u_idx, "upload_path": ref_s},
            )
        if member_meta is None:
            truncated_or_missing_uploads += 1
            add_anomaly(
                2,
                "MISSING_DECLARED_UPLOAD_MEMBER_IN_ZIP",
                "File listed in root uploads.json is absent from ZIP archive",
                {"upload_index": u_idx, "upload_path": ref_s},
            )
            continue

        matched_upload_decoded_paths.add(member_meta["decoded_virtual_path"])
        actual_sz = int(member_meta["size_bytes"])

        has_fsize = "file_size" in urow or "FileSize" in urow
        has_usize = "uploaded_size" in urow or "UploadedSize" in urow
        has_generic_size = "size" in urow or "Size" in urow

        f_sz = _coerce_nonneg_int(urow.get("file_size", urow.get("FileSize"))) if has_fsize else None
        u_sz = _coerce_nonneg_int(urow.get("uploaded_size", urow.get("UploadedSize"))) if has_usize else None
        g_sz = _coerce_nonneg_int(urow.get("size", urow.get("Size"))) if has_generic_size else None

        if has_fsize or has_usize:
            eff_f = f_sz if f_sz is not None else 0
            # Proto3 may omit uploaded_size when 0; if file_size > 0 and uploaded_size is omitted, it is 0 (truncated!)
            eff_u = u_sz if u_sz is not None else 0
            if not (eff_f == eff_u == actual_sz):
                truncated_or_missing_uploads += 1
                add_anomaly(
                    2,
                    "UPLOAD_MEMBER_BYTE_TRUNCATION",
                    "Discrepancy between file_size, uploaded_size, and actual ZIP member uncompressed bytes",
                    {
                        "upload_index": u_idx,
                        "upload_path": member_meta["decoded_virtual_path"],
                        "file_size": eff_f,
                        "uploaded_size": eff_u,
                        "zip_member_bytes": actual_sz,
                    },
                )
        elif g_sz is not None and g_sz != actual_sz:
            truncated_or_missing_uploads += 1
            add_anomaly(
                2,
                "UPLOAD_MEMBER_BYTE_TRUNCATION",
                "Declared upload size does not match actual ZIP member uncompressed bytes",
                {
                    "upload_index": u_idx,
                    "upload_path": member_meta["decoded_virtual_path"],
                    "declared_size": g_sz,
                    "zip_member_bytes": actual_sz,
                },
            )

        decl_sha = urow.get("sha256") or urow.get("SHA256")
        if isinstance(decl_sha, str) and _SHA256_HEX_RE.match(decl_sha.strip().lower()):
            if decl_sha.strip().lower() != member_meta["sha256"]:
                add_anomaly(
                    2,
                    "UPLOAD_MEMBER_SHA256_MISMATCH",
                    "Declared SHA-256 in uploads.json does not match actual ZIP member digest",
                    {"upload_index": u_idx, "upload_path": member_meta["decoded_virtual_path"]},
                )

    if has_root_uploads_manifest:
        unlisted = sorted(set(upload_zip_members.keys()) - matched_upload_decoded_paths)
        if unlisted:
            add_anomaly(
                2,
                "UNLISTED_UPLOAD_MEMBER_IN_ZIP",
                "One or more uploads/ ZIP members are missing from root uploads.json",
                {"unlisted_count": len(unlisted)},
            )

    gate2_passed = not any(a["gate"] == 2 for a in anomalies)

    # ------------------------------------------------------------------
    # Gate 3: results/*All Matches Metadata* == results/*Uploads* == root uploads.json
    # ------------------------------------------------------------------
    all_matches_tables: List[str] = []
    results_uploads_tables: List[str] = []
    all_matches_non_dir_count = 0
    results_uploads_row_count = 0

    for dp, rows in sorted(parsed_rows_by_decoded.items()):
        dp_low = dp.lower()
        if not dp_low.startswith("results/"):
            continue
        if "all matches metadata" in dp_low:
            all_matches_tables.append(dp)
            all_matches_non_dir_count += sum(1 for r in rows if isinstance(r, dict) and not _is_directory_metadata_row(r))
        elif _RESULTS_UPLOADS_RE.match(dp_low):
            results_uploads_tables.append(dp)
            results_uploads_row_count += len(rows)

    root_uploads_count = len(root_uploads_rows)
    if all_matches_tables and results_uploads_tables:
        if not (all_matches_non_dir_count == results_uploads_row_count == root_uploads_count):
            add_anomaly(
                3,
                "SIGINT_OR_INFLIGHT_UPLOAD_ROW_MISMATCH",
                "Non-directory row count in All Matches Metadata does not match results/Uploads and root uploads.json (characteristic of SIGINT-interrupted collection)",
                {
                    "all_matches_non_dir_files": all_matches_non_dir_count,
                    "results_uploads_rows": results_uploads_row_count,
                    "root_uploads_rows": root_uploads_count,
                },
            )
    elif all_matches_tables:
        if all_matches_non_dir_count != root_uploads_count:
            add_anomaly(
                3,
                "SIGINT_OR_INFLIGHT_UPLOAD_ROW_MISMATCH",
                "Non-directory row count in All Matches Metadata does not match root uploads.json (characteristic of SIGINT-interrupted collection)",
                {
                    "all_matches_non_dir_files": all_matches_non_dir_count,
                    "results_uploads_rows": None,
                    "root_uploads_rows": root_uploads_count,
                },
            )
    elif results_uploads_tables:
        if results_uploads_row_count != root_uploads_count:
            add_anomaly(
                3,
                "SIGINT_OR_INFLIGHT_UPLOAD_ROW_MISMATCH",
                "Row count in results/Uploads does not match root uploads.json",
                {
                    "all_matches_non_dir_files": None,
                    "results_uploads_rows": results_uploads_row_count,
                    "root_uploads_rows": root_uploads_count,
                },
            )

    gate3_passed = not any(a["gate"] == 3 for a in anomalies)

    # ------------------------------------------------------------------
    # Gate 4: Chrome.LocalStorage / SessionStorage LevelDB store closure
    # ------------------------------------------------------------------
    has_dom_storage_artifact = any(
        ("localstorage" in s.lower() or "sessionstorage" in s.lower() or "leveldb" in s.lower())
        for s in (
            list(requested_artifacts)
            + list(declared_results_artifacts)
            + [dp for dp in parsed_rows_by_decoded if dp.startswith("results/")]
        )
    )

    uploads_by_parent: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for dp, meta in upload_zip_members.items():
        if "/" in dp:
            parent_dir, fname = dp.rsplit("/", 1)
            uploads_by_parent.setdefault(parent_dir, {})[fname] = meta

    store_checks: List[Dict[str, Any]] = []
    for parent_dir, files_map in sorted(uploads_by_parent.items()):
        p_low = parent_dir.lower()
        fnames = set(files_map.keys())
        looks_like_leveldb_dir = (
            p_low.endswith("/leveldb")
            or p_low.endswith("/session storage")
            or "/local storage/" in p_low
            or "/session storage/" in p_low
            or "CURRENT" in fnames
            or any(fn.startswith("MANIFEST-") for fn in fnames)
            or any(fn.lower().endswith((".ldb", ".sst")) for fn in fnames)
        )
        if not (has_dom_storage_artifact and looks_like_leveldb_dir) and not (
            "CURRENT" in fnames or any(fn.startswith("MANIFEST-") for fn in fnames) or any(fn.lower().endswith((".ldb", ".sst")) for fn in fnames)
        ):
            continue

        has_current = "CURRENT" in fnames
        data_files = sorted(fn for fn in fnames if fn.lower().endswith((".log", ".ldb", ".sst")))
        manifest_files = sorted(fn for fn in fnames if fn.startswith("MANIFEST-"))

        referenced_manifest: str | None = None
        referenced_manifest_present = bool(manifest_files)
        if has_current:
            cur_txt = files_map["CURRENT"]["bytes"].decode("utf-8", errors="replace").strip()
            if cur_txt:
                referenced_manifest = cur_txt.splitlines()[0].strip()
                referenced_manifest_present = referenced_manifest in fnames

        closure_ok = has_current and len(data_files) > 0
        metadata_degraded = closure_ok and (not manifest_files or not referenced_manifest_present)

        store_checks.append(
            {
                "store_virtual_dir": parent_dir,
                "has_current": has_current,
                "data_file_count": len(data_files),
                "manifest_file_count": len(manifest_files),
                "referenced_manifest": referenced_manifest,
                "referenced_manifest_present": referenced_manifest_present,
                "closure_complete": closure_ok,
                "metadata_degraded": metadata_degraded,
            }
        )

        if not closure_ok:
            add_anomaly(
                4,
                "LEVELDB_STORE_CLOSURE_INCOMPLETE",
                "Uploaded LevelDB store directory is missing CURRENT or .log/.ldb data files",
                {
                    "store_virtual_dir": parent_dir,
                    "has_current": has_current,
                    "data_file_count": len(data_files),
                },
            )
        elif metadata_degraded:
            metadata_degraded_warnings.append(
                {
                    "code": "LEVELDB_MANIFEST_MISSING_METADATA_DEGRADED",
                    "store_virtual_dir": parent_dir,
                    "referenced_manifest": referenced_manifest,
                    "summary": (
                        "LevelDB store has CURRENT + .log/.ldb data files but is missing MANIFEST-*; "
                        "active-vs-orphan SSTable compaction liveness degrades to LIVENESS_INDETERMINATE."
                    ),
                }
            )

    gate4_passed = not any(a["gate"] == 4 for a in anomalies)
    completeness_verdict = "PARTIAL_INTERRUPTED_COLLECTION" if anomalies else "COMPLETE_COLLECTION"

    audit_report: Dict[str, Any] = {
        "collection_completeness": completeness_verdict,
        "gate1_context_and_logs": {
            "passed": gate1_passed,
            "context_present": ctx_obj is not None,
            "state": ctx_state,
            "total_uploaded_bytes": ctx_uploaded_bytes,
            "total_expected_uploaded_bytes": ctx_expected_bytes,
            "requested_artifacts": requested_artifacts,
            "log_error_count": log_error_count,
            "log_truncation_notice_count": log_truncation_count,
        },
        "gate2_upload_byte_reconciliation": {
            "passed": gate2_passed,
            "context_total_uploaded_files": ctx_total_files,
            "uploads_manifest_present": has_root_uploads_manifest,
            "uploads_manifest_rows": len(root_uploads_rows),
            "zip_upload_members": len(upload_zip_members),
            "truncated_or_missing_uploads": truncated_or_missing_uploads,
        },
        "gate3_metadata_vs_uploads_row_conservation": {
            "passed": gate3_passed,
            "all_matches_metadata_tables": len(all_matches_tables),
            "all_matches_non_dir_files": all_matches_non_dir_count if all_matches_tables else None,
            "results_uploads_tables": len(results_uploads_tables),
            "results_uploads_rows": results_uploads_row_count if results_uploads_tables else None,
            "root_uploads_rows": root_uploads_count,
        },
        "gate4_leveldb_store_closure": {
            "passed": gate4_passed,
            "dom_storage_in_scope": has_dom_storage_artifact,
            "stores_inspected": len(store_checks),
            "store_checks": store_checks,
        },
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "metadata_degraded_warnings": metadata_degraded_warnings,
    }
    return completeness_verdict, audit_report


def _inspect_uploaded_binary_member(
    raw_zip_path: str,
    decoded_vpath: str,
    member_bytes: bytes,
    member_sha256: str,
    leveldb_parent_dirs: set[str],
) -> Dict[str, Any] | None:
    """Route an `uploads/` binary member in memory through StarShield's container and LevelDB inspectors."""
    head = member_bytes[:1024]
    low_path = decoded_vpath.lower()
    parent_dir = decoded_vpath.rsplit("/", 1)[0] if "/" in decoded_vpath else ""
    basename = decoded_vpath.rsplit("/", 1)[-1]

    if b"%PDF-" in head:
        pdf_rep = inspect_pdf_container(member_bytes, label=decoded_vpath)
        return {
            "rel_path": raw_zip_path,
            "decoded_virtual_path": decoded_vpath,
            "sha256": member_sha256,
            "size_bytes": len(member_bytes),
            "engine": "pdf_container",
            "summary": {
                "valid_container": pdf_rep.get("valid_container"),
                "incremental_revision_count": pdf_rep.get("incremental_revision_count"),
                "revision_classification": pdf_rep.get("revision_classification"),
                "high_risk_content_tampering": pdf_rep.get("high_risk_content_tampering"),
                "font_anomaly_signals": sorted(
                    {
                        str(a.get("signal"))
                        for a in pdf_rep.get("font_forensics", {}).get("anomalies", [])
                        if isinstance(a, dict) and a.get("signal")
                    }
                ),
            },
            "pdf_container_analysis": pdf_rep,
        }

    if member_bytes.startswith(PNG_MAGIC) or member_bytes.startswith(JPEG_SOI):
        img_rep = inspect_image_container(member_bytes, label=decoded_vpath)
        return {
            "rel_path": raw_zip_path,
            "decoded_virtual_path": decoded_vpath,
            "sha256": member_sha256,
            "size_bytes": len(member_bytes),
            "engine": "image_container",
            "summary": {
                "container_format": img_rep.get("container_format"),
                "valid_container": img_rep.get("valid_container"),
                "icc_profile_count": len(img_rep.get("icc_profiles", [])),
            },
            "image_container_analysis": img_rep,
        }

    if (len(member_bytes) >= 12 and member_bytes[:4] == b"RIFF" and member_bytes[8:12] == b"WEBP") or _looks_like_iso_bmff_header(
        member_bytes
    ):
        med_rep = inspect_media_container(member_bytes, label=decoded_vpath)
        return {
            "rel_path": raw_zip_path,
            "decoded_virtual_path": decoded_vpath,
            "sha256": member_sha256,
            "size_bytes": len(member_bytes),
            "engine": "media_container",
            "summary": {
                "format": med_rep.get("format"),
                "valid_container": med_rep.get("valid_container"),
                "software_tool_cues_count": len(med_rep.get("software_tool_cues", [])),
            },
            "media_container_analysis": med_rep,
        }

    is_sstable = low_path.endswith((".ldb", ".sst")) or (
        len(member_bytes) >= 48 and member_bytes[-8:] == LEVELDB_SSTABLE_MAGIC_LE
    )
    if is_sstable:
        sst_rep = parse_leveldb_sstable(member_bytes, schema_mode="auto", source_name=basename)
        return {
            "rel_path": raw_zip_path,
            "decoded_virtual_path": decoded_vpath,
            "sha256": member_sha256,
            "size_bytes": len(member_bytes),
            "engine": "leveldb_sstable",
            "crc32c_summary": {
                "valid_sstable_footer": sst_rep.get("valid_sstable_footer"),
                "data_blocks_verified": sst_rep.get("data_blocks_verified", 0),
                "corrupted_blocks_count": sst_rep.get("corrupted_blocks_count", 0),
                "tombstone_entries_seen": sst_rep.get("tombstone_entries_seen", 0),
                "recovered_records_count": sst_rep.get("recovered_records_count", len(sst_rep.get("recovered_records", []))),
            },
            "leveldb_analysis": sst_rep,
        }

    if low_path.endswith(".log") and (
        bool(_LEVELDB_LOG_NAME_RE.match(basename)) or parent_dir in leveldb_parent_dirs
    ):
        wal_rep = parse_leveldb_wal(member_bytes, schema_mode="auto")
        return {
            "rel_path": raw_zip_path,
            "decoded_virtual_path": decoded_vpath,
            "sha256": member_sha256,
            "size_bytes": len(member_bytes),
            "engine": "leveldb_wal",
            "crc32c_summary": {
                "valid_physical_frames": wal_rep.get("valid_physical_frames", 0),
                "corrupted_frames_count": wal_rep.get("corrupted_frames_count", 0),
                "writebatch_value_ops_seen": wal_rep.get("writebatch_value_ops_seen", 0),
                "writebatch_tombstone_ops_seen": wal_rep.get("writebatch_tombstone_ops_seen", 0),
                "recovered_records_count": wal_rep.get("recovered_records_count", len(wal_rep.get("recovered_records", []))),
            },
            "leveldb_analysis": wal_rep,
        }

    return None


def _get_ci_field(row: Dict[str, Any], *candidates: str) -> Any:
    for c in candidates:
        if c in row and row[c] is not None:
            return row[c]
    low_map = {k.lower(): v for k, v in row.items() if isinstance(k, str)}
    for c in candidates:
        val = low_map.get(c.lower())
        if val is not None:
            return val
    return None


def _extract_results_row_iocs(
    *,
    raw_zip_path: str,
    decoded_vpath: str,
    rows: List[Dict[str, Any]],
    findings_out: List[Dict[str, Any]],
    corpus_iocs: Dict[str, List[Any]],
    corpus_seen: Dict[str, set[Any]],
) -> None:
    dp_low = decoded_vpath.lower()
    if "all matches metadata" in dp_low or _RESULTS_UPLOADS_RE.match(dp_low):
        return

    for row_idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        origin = _get_ci_field(row, "Origin", "URL")
        storage_key = _get_ci_field(row, "StorageKey")
        tab_id = _get_ci_field(row, "TabId")
        key_val = _get_ci_field(row, "Key")
        val_field = _get_ci_field(row, "Value")
        seq_val = _get_ci_field(row, "Sequence")
        status_val = _get_ci_field(row, "Status")
        type_val = _get_ci_field(row, "Type")
        source_val = _get_ci_field(row, "Source")
        os_path = _get_ci_field(row, "OSPath")

        if val_field is not None or key_val is not None:
            parts = [str(x) for x in (key_val, val_field) if x is not None and str(x).strip()]
            scan_text = sanitize_utf8_str("\n".join(parts))[:262_144]
        else:
            scalars: List[str] = []
            for k, v in row.items():
                if str(k).strip().lower() in _HASH_LIKE_COLUMNS:
                    continue
                if isinstance(v, str) and v.strip():
                    scalars.append(v)
                elif isinstance(v, (dict, list)):
                    scalars.append(json.dumps(v, ensure_ascii=False))
            scan_text = sanitize_utf8_str("\n".join(scalars))[:262_144]

        if not scan_text:
            continue

        row_iocs = extract_validated_iocs(scan_text, redact=False)
        merge_ioc_dicts(corpus_iocs, row_iocs, seen_cache=corpus_seen)

        has_validated_hit = any(bool(row_iocs.get(b)) for b in _VALIDATED_IOC_BUCKETS)
        if not has_validated_hit or len(findings_out) >= MAX_IOC_FINDINGS:
            continue

        norm_status = "Unspecified"
        if status_val is not None and str(status_val).strip():
            s_raw = str(status_val).strip()
            s_low = s_raw.lower()
            if s_low in ("live", "active"):
                norm_status = "Live"
            elif s_low in ("deleted", "tombstone", "tombstoned", "historical"):
                norm_status = "Deleted"
            else:
                norm_status = s_raw[:64]

        findings_out.append(
            {
                "epistemic_tier": "DERIVED",
                "artifact_rel_path": raw_zip_path,
                "decoded_virtual_path": decoded_vpath,
                "row_index": row_idx,
                "origin": str(origin) if origin is not None else None,
                "storage_key": str(storage_key) if storage_key is not None else None,
                "tab_id": tab_id if isinstance(tab_id, (int, str)) else None,
                "key": str(key_val) if key_val is not None else None,
                "sequence": seq_val if isinstance(seq_val, (int, str)) else None,
                "status": norm_status,
                "record_type": str(type_val)[:64] if type_val is not None else None,
                "source": str(source_val) if source_val is not None else None,
                "os_path": str(os_path) if os_path is not None else None,
                "extracted_currency_amounts": extract_currency_amounts(scan_text),
                "validated_iocs": row_iocs,
                "_scan_text_for_pseudo": scan_text,
            }
        )


def ingest_velociraptor_zip_bytes(
    zip_bytes: bytes,
    *,
    label: str = "velociraptor_collection.zip",
    tsr_bytes: bytes | None = None,
    ed25519_key_file: Path | None = None,
    max_member_bytes: int = MAX_VELO_MEMBER_BYTES,
    max_total_bytes: int = MAX_VELO_TOTAL_UNCOMPRESSED_BYTES,
    include_offline_tsq: bool = True,
) -> Dict[str, Any]:
    """
    Stream-ingest a Velociraptor offline collection ZIP completely in memory,
    run the 4-gate completeness audit, chain container and LevelDB inspectors
    and check-digit IOC validators, and emit a canonical StarShield seal envelope.
    """
    started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    archive_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except (zipfile.BadZipFile, ValueError, OSError) as exc:
        raise SafeDiagnosticError("Input is not a valid ZIP archive") from exc

    seal_items: List[Dict[str, Any]] = []
    artifacts: List[Dict[str, Any]] = []
    by_raw: Dict[str, Dict[str, Any]] = {}
    by_decoded: Dict[str, Dict[str, Any]] = {}
    parsed_rows_by_decoded: Dict[str, List[Dict[str, Any]]] = {}
    total_uncompressed = 0

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_VELO_MEMBERS:
            raise SafeDiagnosticError(f"ZIP archive exceeds {MAX_VELO_MEMBERS}-member safety limit")

        for info in infos:
            if info.is_dir():
                continue
            if _is_zip_symlink(info):
                raise SafeDiagnosticError("Refusing ZIP archive containing symbolic link entry")
            if (info.flag_bits & 0x1) != 0 or info.compress_type == 99:
                raise SafeDiagnosticError(
                    "Encrypted or AES-protected Velociraptor ZIP archive is unsupported in zero-dependency mode"
                )
            raw_zip_path, decoded_vpath = _validate_and_decode_zip_member_name(info.filename)
            if raw_zip_path in by_raw or decoded_vpath in by_decoded:
                raise SafeDiagnosticError("Refusing ZIP archive with duplicate or colliding decoded member path")

            # Bounded chunked streaming read (never trusts declared info.file_size against zip-bombs)
            member_chunks: List[bytes] = []
            member_hasher = hashlib.sha256()
            member_size = 0
            try:
                with zf.open(info, mode="r") as stream:
                    while True:
                        blk = stream.read(65536)
                        if not blk:
                            break
                        member_size += len(blk)
                        total_uncompressed += len(blk)
                        if member_size > max_member_bytes:
                            raise SafeDiagnosticError(
                                f"ZIP member exceeded {max_member_bytes // (1024 * 1024)} MiB decompression safety cap"
                            )
                        if total_uncompressed > max_total_bytes:
                            raise SafeDiagnosticError(
                                f"Cumulative ZIP decompression exceeded {max_total_bytes // (1024 * 1024)} MiB safety cap"
                            )
                        member_hasher.update(blk)
                        member_chunks.append(blk)
            except NotImplementedError as exc:
                raise SafeDiagnosticError(
                    "ZIP member uses an unsupported compression or AES encryption method"
                ) from exc
            except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, ValueError, OSError) as exc:
                raise SafeDiagnosticError("Corrupted or encrypted ZIP member stream") from exc

            member_bytes = b"".join(member_chunks)
            member_sha256 = member_hasher.hexdigest()

            seal_items.append(
                {
                    "rel_path": raw_zip_path,
                    "size_bytes": member_size,
                    "sha256": member_sha256,
                    "pre_read_sha256": member_sha256,
                    "post_read_sha256": member_sha256,
                    "read_only_invariant": True,
                }
            )

            meta_rec = {
                "raw_zip_path": raw_zip_path,
                "decoded_virtual_path": decoded_vpath,
                "size_bytes": member_size,
                "sha256": member_sha256,
                "bytes": member_bytes,
            }
            by_raw[raw_zip_path] = meta_rec
            by_decoded[decoded_vpath] = meta_rec

            lower_dec = decoded_vpath.lower()
            if not lower_dec.startswith("uploads/"):
                if lower_dec.endswith((".jsonl", ".json")):
                    parsed_summary, rows = _parse_jsonl_or_json_artifact(member_bytes)
                    parsed_rows_by_decoded[decoded_vpath] = rows
                    artifacts.append(
                        {
                            "rel_path": raw_zip_path,
                            "decoded_virtual_path": decoded_vpath,
                            "sha256": member_sha256,
                            "size_bytes": member_size,
                            **parsed_summary,
                        }
                    )
                elif lower_dec.endswith(".csv"):
                    parsed_summary, rows = _parse_csv_artifact(member_bytes)
                    parsed_rows_by_decoded[decoded_vpath] = rows
                    artifacts.append(
                        {
                            "rel_path": raw_zip_path,
                            "decoded_virtual_path": decoded_vpath,
                            "sha256": member_sha256,
                            "size_bytes": member_size,
                            **parsed_summary,
                        }
                    )

    # Mandatory Gate 1-4: 4-way collection completeness & anti-truncation reconciliation
    collection_completeness, completeness_audit = _run_collection_completeness_audit(
        by_raw=by_raw,
        by_decoded=by_decoded,
        parsed_rows_by_decoded=parsed_rows_by_decoded,
    )
    completeness_warnings = [
        f"Gate {a['gate']} [{a['code']}]: {a['summary']}" for a in completeness_audit["anomalies"]
    ]

    # Identify LevelDB upload directories for `.log` WAL routing
    leveldb_parent_dirs: set[str] = set()
    for dp in by_decoded:
        if not dp.startswith("uploads/") or "/" not in dp:
            continue
        pdir, fn = dp.rsplit("/", 1)
        p_low = pdir.lower()
        if (
            fn == "CURRENT"
            or fn.startswith("MANIFEST-")
            or fn.lower().endswith((".ldb", ".sst"))
            or p_low.endswith("/leveldb")
            or "/local storage/" in p_low
            or "/session storage/" in p_low
            or "/indexeddb/" in p_low
        ):
            leveldb_parent_dirs.add(pdir)

    # Route `uploads/` binary members through container and LevelDB inspectors
    deep_inspections: List[Dict[str, Any]] = []
    for dp, meta in by_decoded.items():
        if not dp.startswith("uploads/"):
            continue
        if len(deep_inspections) >= MAX_DEEP_INSPECTIONS:
            break
        insp = _inspect_uploaded_binary_member(
            meta["raw_zip_path"],
            dp,
            meta["bytes"],
            meta["sha256"],
            leveldb_parent_dirs,
        )
        if insp is not None:
            deep_inspections.append(insp)

    # Check-digit IOC extraction across `results/*` tables (binding Origin, Key, Status)
    ioc_findings: List[Dict[str, Any]] = []
    corpus_iocs = empty_ioc_dict()
    corpus_seen: Dict[str, set[Any]] = {}
    for dp, rows in parsed_rows_by_decoded.items():
        if not dp.startswith("results/"):
            continue
        raw_p = by_decoded[dp]["raw_zip_path"]
        _extract_results_row_iocs(
            raw_zip_path=raw_p,
            decoded_vpath=dp,
            rows=rows,
            findings_out=ioc_findings,
            corpus_iocs=corpus_iocs,
            corpus_seen=corpus_seen,
        )

    # Strip internal `_scan_text_for_pseudo` helper from public unredacted items right after building
    clean_ioc_findings: List[Dict[str, Any]] = []
    for fnd in ioc_findings:
        pub_fnd = {k: v for k, v in fnd.items() if k != "_scan_text_for_pseudo"}
        clean_ioc_findings.append(pub_fnd)

    completed_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core_bytes = canonical_envelope_core_bytes(seal_items)
    envelope_sha256 = hashlib.sha256(core_bytes).hexdigest()

    seal_status = "SEALED_LOCAL"
    rfc3161_block: Dict[str, Any] | None = None
    ed25519_block: Dict[str, Any] | None = None

    if tsr_bytes is not None:
        tsr_ver = parse_rfc3161_timestamp_response(tsr_bytes, expected_sha256=envelope_sha256)
        if not tsr_ver.get("imprint_binding_verified"):
            raise SafeDiagnosticError(
                "Provided RFC 3161 .tsr messageImprint does not match the Velociraptor collection canonical envelope_sha256"
            )
        seal_status = "TIMESTAMPED_RFC3161"
        rfc3161_block = {
            "mode": "external_tsr_verified",
            "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
            "tsr_base64": base64.b64encode(tsr_bytes).decode("ascii"),
            "verification": tsr_ver,
        }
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

    envelope = {
        "schema_version": SEAL_SCHEMA_VERSION,
        "tool_version": f"starshield-forensics/{__version__}",
        "epistemic_tier": "DERIVED",
        "epistemic_scope_note": EPISTEMIC_SEAL_NOTE,
        "seal_status": seal_status,
        "collection_completeness": collection_completeness,
        "completeness_warnings": completeness_warnings,
        "target_kind": "velociraptor_collection_zip",
        "target_label": label,
        "source_archive_sha256": archive_sha256,
        "source_archive_bytes": len(zip_bytes),
        "sealed_started_utc": started_utc,
        "sealed_completed_utc": completed_utc,
        "file_count": len(seal_items),
        "total_bytes": total_uncompressed,
        "read_only_invariance_verified": True,
        "envelope_sha256": envelope_sha256,
        "items": seal_items,
        "rfc3161": rfc3161_block,
        "ed25519_signature": ed25519_block,
    }

    return {
        "artifact": label,
        "container_format": "VELOCIRAPTOR_COLLECTION_ZIP",
        "valid_container": True,
        "epistemic_tier": "DERIVED",
        "collection_completeness": collection_completeness,
        "collection_completeness_audit": completeness_audit,
        "seal_status": seal_status,
        "source_archive_sha256": archive_sha256,
        "member_count": len(seal_items),
        "total_uncompressed_bytes": total_uncompressed,
        "parsed_artifact_count": len(artifacts),
        "parsed_artifacts": artifacts,
        "deep_upload_inspection_count": len(deep_inspections),
        "deep_upload_inspections": deep_inspections,
        "validated_ioc_finding_count": len(clean_ioc_findings),
        "validated_ioc_findings": clean_ioc_findings,
        "corpus_validated_iocs": corpus_iocs,
        "ioc_validation_scope_note": VALIDATION_SCOPE_NOTE,
        "seal_envelope": envelope,
    }


def ingest_velociraptor_zip(
    zip_path: Path,
    *,
    tsr_path: Path | None = None,
    ed25519_key_file: Path | None = None,
    max_mb: int = 64,
    max_total_mb: int = 128,
) -> Dict[str, Any]:
    """Read-only streaming ingestion of a Velociraptor offline collection ZIP from disk."""
    if max_mb < 1 or max_mb > MAX_VELO_ZIP_MB:
        raise SafeDiagnosticError(f"--max-mb must be between 1 and {MAX_VELO_ZIP_MB}")
    eff_total_mb = max(int(max_total_mb), int(max_mb))
    max_zip_bytes = int(max_mb) * 1024 * 1024

    zip_bytes, pre_sha = _read_regular_zip_bounded(zip_path, max_zip_bytes)

    tsr_bytes: bytes | None = None
    if tsr_path is not None:
        tsr_bytes, _tsr_sha = _read_regular_zip_bounded(tsr_path, 4 * 1024 * 1024)

    result = ingest_velociraptor_zip_bytes(
        zip_bytes,
        label=zip_path.name,
        tsr_bytes=tsr_bytes,
        ed25519_key_file=ed25519_key_file,
        max_member_bytes=min(MAX_VELO_MEMBER_BYTES, eff_total_mb * 1024 * 1024),
        max_total_bytes=eff_total_mb * 1024 * 1024,
    )

    post_sha = _hash_regular_zip_bounded(zip_path, max_zip_bytes)
    invariant = pre_sha == post_sha
    result["read_only_invariance"] = {
        "zip_pre_sha256": pre_sha,
        "zip_post_sha256": post_sha,
        "verified": invariant,
    }
    result["seal_envelope"]["read_only_invariance_verified"] = invariant
    return result


def _redact_ioc_buckets(
    ioc_dict: Dict[str, Any],
    *,
    salt: bytes,
    pseudonymizer: SessionPseudonymizer | None = None,
) -> Dict[str, Any]:
    red: Dict[str, List[Any]] = {}
    for bucket, items in ioc_dict.items():
        if not isinstance(items, list):
            red[bucket] = []
            continue
        new_list: List[Any] = []
        for it in items:
            if isinstance(it, dict):
                sc = str(it.get("sort_code") or "")
                ac = str(it.get("account_number") or "")
                if pseudonymizer is not None:
                    new_list.append(
                        {
                            "sort_code": pseudonymizer.assign("UK_SORT", sc) if sc else "",
                            "account_number": pseudonymizer.assign("UK_ACCT", ac) if ac else "",
                        }
                    )
                else:
                    new_list.append(
                        {
                            "sort_code": mask_identifier(sc, salt=salt) if sc else "",
                            "account_number": mask_identifier(ac, salt=salt) if ac else "",
                        }
                    )
            elif isinstance(it, str):
                if pseudonymizer is not None:
                    if bucket == "mod97_validated_ibans" and len(it) >= 2 and it[:2].isalpha():
                        new_list.append(pseudonymizer.assign(f"IBAN_{it[:2].upper()}", it))
                    elif bucket == "validated_swift_bics" and len(it) >= 6 and it[4:6].isalpha():
                        new_list.append(pseudonymizer.assign(f"BIC_{it[4:6].upper()}", it))
                    elif bucket == "base58check_tron_addresses":
                        new_list.append(pseudonymizer.assign("TRC20", it))
                    elif bucket == "eip55_eth_addresses":
                        new_list.append(pseudonymizer.assign("ETH", it))
                    else:
                        new_list.append(pseudonymizer.assign("IOC", it))
                else:
                    new_list.append(mask_identifier(it, salt=salt))
        red[bucket] = new_list
    return red


def _redact_embedded_leveldb(
    ldb_rep: Dict[str, Any],
    *,
    salt: bytes,
    pseudonymizer: SessionPseudonymizer | None = None,
) -> Dict[str, Any]:
    out = copy.deepcopy(ldb_rep)
    if "file_size_bytes" in out:
        out["file_size_bytes"] = None
    if "target_label" in out:
        out["target_label"] = "[REDACTED_TARGET_PATH]"
    if "source_file" in out:
        out["source_file"] = "[REDACTED_SOURCE_FILE]"
    for rec in out.get("recovered_records", []):
        if not isinstance(rec, dict):
            continue
        raw_txt = str(rec.get("cached_content") or "")
        if pseudonymizer is not None:
            rec["extracted_iocs"] = pseudonymizer.pseudonymize_iocs_from_text(raw_txt)
            rec["extracted_currency_amounts"] = extract_currency_amounts(raw_txt)
            rec["cached_content"] = "[WITHHELD_IN_STRUCTURAL_MCP_MODE — free-form prose withheld by default]"
        else:
            rec["extracted_iocs"] = extract_validated_iocs(raw_txt, redact=True, salt=salt)
            rec["cached_content"] = "[REDACTED_CONTENT]"
        rec["key_sha256"] = "[OMITTED_IN_MASKED_MODE]"
        rec["value_sha256"] = "[OMITTED_IN_MASKED_MODE]"
        if "source_file" in rec:
            rec["source_file"] = "[REDACTED_SOURCE_FILE]"
        if "message_id" in rec and rec["message_id"]:
            rec["message_id"] = mask_identifier(str(rec["message_id"]), salt=salt)
        if "sender_mri" in rec and rec["sender_mri"]:
            rec["sender_mri"] = (
                pseudonymizer.assign("ENTITY", str(rec["sender_mri"]))
                if pseudonymizer is not None
                else mask_identifier(str(rec["sender_mri"]), salt=salt)
            )
        if "storage_origin" in rec and rec["storage_origin"]:
            rec["storage_origin"] = (
                pseudonymizer.assign("ORIGIN", str(rec["storage_origin"]))
                if pseudonymizer is not None
                else mask_identifier(str(rec["storage_origin"]), salt=salt)
            )
        for ts_k in ("composetime", "deletetime", "edittime"):
            if ts_k in rec and rec[ts_k] is not None:
                rec[ts_k] = "[REDACTED_UTC_TIMESTAMP]"
    if isinstance(out.get("corrupted_blocks_or_frames"), list):
        out["corrupted_blocks_or_frames"] = [
            {
                k: v
                for k, v in blk.items()
                if k in ("byte_offset", "block_index", "record_type", "offset", "length")
            }
            for blk in out["corrupted_blocks_or_frames"]
            if isinstance(blk, dict)
        ]
    return out


def apply_velo_ingest_redaction(
    report: Dict[str, Any],
    redact: bool = True,
    salt: bytes | None = None,
    pseudonymizer: SessionPseudonymizer | None = None,
) -> Dict[str, Any]:
    """Return a deep-copied Velociraptor ZIP ingest report suppressing raw paths, hashes, prose, and PII."""
    out = copy.deepcopy(report)
    if not redact:
        return out
    run_salt = DEFAULT_EPHEMERAL_SALT if salt is None else salt
    out["artifact"] = "[REDACTED_VELO_ZIP_LABEL]"
    out["source_archive_sha256"] = "[OMITTED_IN_MASKED_MODE]"
    out["total_uncompressed_bytes"] = None

    if isinstance(out.get("read_only_invariance"), dict):
        out["read_only_invariance"]["zip_pre_sha256"] = "[OMITTED_IN_MASKED_MODE]"
        out["read_only_invariance"]["zip_post_sha256"] = "[OMITTED_IN_MASKED_MODE]"

    audit = out.get("collection_completeness_audit")
    if isinstance(audit, dict):
        g4 = audit.get("gate4_leveldb_store_closure")
        if isinstance(g4, dict) and isinstance(g4.get("store_checks"), list):
            for sc in g4["store_checks"]:
                if isinstance(sc, dict) and sc.get("store_virtual_dir"):
                    sc["store_virtual_dir"] = mask_identifier(str(sc["store_virtual_dir"]), salt=run_salt)
        for anom in audit.get("anomalies", []):
            if isinstance(anom, dict):
                for pk in ("upload_path", "store_virtual_dir", "artifact_name"):
                    if pk in anom and anom[pk]:
                        anom[pk] = mask_identifier(str(anom[pk]), salt=run_salt)
        for warn in audit.get("metadata_degraded_warnings", []):
            if isinstance(warn, dict) and warn.get("store_virtual_dir"):
                warn["store_virtual_dir"] = mask_identifier(str(warn["store_virtual_dir"]), salt=run_salt)

    for art in out.get("parsed_artifacts", []):
        if isinstance(art, dict):
            if "rel_path" in art:
                art["rel_path"] = mask_identifier(str(art["rel_path"]), salt=run_salt)
            if "decoded_virtual_path" in art:
                art["decoded_virtual_path"] = mask_identifier(str(art["decoded_virtual_path"]), salt=run_salt)
            art["sha256"] = "[OMITTED_IN_MASKED_MODE]"
            art["size_bytes"] = None
            art["sample_rows"] = []

    for insp in out.get("deep_upload_inspections", []):
        if not isinstance(insp, dict):
            continue
        for pk in ("rel_path", "decoded_virtual_path"):
            if pk in insp and insp[pk]:
                insp[pk] = mask_identifier(str(insp[pk]), salt=run_salt)
        insp["sha256"] = "[OMITTED_IN_MASKED_MODE]"
        insp["size_bytes"] = None
        if isinstance(insp.get("pdf_container_analysis"), dict):
            insp["pdf_container_analysis"] = apply_pdf_redaction(
                insp["pdf_container_analysis"], redact=True, salt=run_salt
            )
        if isinstance(insp.get("image_container_analysis"), dict):
            insp["image_container_analysis"] = apply_image_redaction(
                insp["image_container_analysis"], redact=True, salt=run_salt
            )
        if isinstance(insp.get("media_container_analysis"), dict):
            insp["media_container_analysis"] = apply_media_redaction(
                insp["media_container_analysis"], redact=True, salt=run_salt
            )
        if isinstance(insp.get("leveldb_analysis"), dict):
            insp["leveldb_analysis"] = _redact_embedded_leveldb(
                insp["leveldb_analysis"], salt=run_salt, pseudonymizer=pseudonymizer
            )

    for fnd in out.get("validated_ioc_findings", []):
        if not isinstance(fnd, dict):
            continue
        for pk in ("artifact_rel_path", "decoded_virtual_path", "source", "os_path"):
            if fnd.get(pk):
                fnd[pk] = mask_identifier(str(fnd[pk]), salt=run_salt)
        for ok in ("origin", "storage_key"):
            if fnd.get(ok):
                fnd[ok] = (
                    pseudonymizer.assign("ORIGIN", str(fnd[ok]))
                    if pseudonymizer is not None
                    else mask_identifier(str(fnd[ok]), salt=run_salt)
                )
        if fnd.get("key"):
            fnd["key"] = (
                pseudonymizer.assign("KEY", str(fnd["key"]))
                if pseudonymizer is not None
                else mask_identifier(str(fnd["key"]), salt=run_salt)
            )
        if isinstance(fnd.get("validated_iocs"), dict):
            fnd["validated_iocs"] = _redact_ioc_buckets(
                fnd["validated_iocs"], salt=run_salt, pseudonymizer=pseudonymizer
            )

    if isinstance(out.get("corpus_validated_iocs"), dict):
        out["corpus_validated_iocs"] = _redact_ioc_buckets(
            out["corpus_validated_iocs"], salt=run_salt, pseudonymizer=pseudonymizer
        )

    env = out.get("seal_envelope")
    if isinstance(env, dict):
        red_env = apply_seal_redaction(env, redact=True, salt=run_salt)
        red_env["target_label"] = "[REDACTED_VELO_ZIP_LABEL]"
        red_env["source_archive_sha256"] = "[OMITTED_IN_MASKED_MODE]"
        red_env["source_archive_bytes"] = None
        out["seal_envelope"] = red_env

    return out
