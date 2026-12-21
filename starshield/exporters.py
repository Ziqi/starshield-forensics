#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Ziqi Xiao
# SPDX-License-Identifier: MIT
"""
Standardized Forensic Interchange Exporters (`starshield.exporters`):
  1. CASE / UCO 1.3.0 JSON-LD (`export_case_uco_jsonld`)
     - Deterministic UUIDv5 IRIs (`kb:`) keyed from canonically sorted item tuples (zero wall-clock
       or list-order drift, and unique non-colliding `@id` per Hash facet).
     - Emits `case-investigation:InvestigativeAction`, `uco-observable:ObservableObject`,
       `FileFacet`, `ContentDataFacet`, typed `uco-types:Hash` (`uco-vocabulary:HashNameVocab`),
       and optional RFC 3161 / Ed25519 provenance annotations.
     - Strictly omits raw hashes, exact byte sizes, filenames, and exact timestamps when `redact=True`.
  2. Google Timesketch JSONL (`export_timesketch_jsonl`)
     - Strictly RFC 8259 JSONL (`allow_nan=False`), one valid JSON object per line with
       Timesketch-required keys: `message`, `datetime` (validated ISO-8601 UTC `...Z`),
       `timestamp_desc`, and `data_type`.
     - Normalizes both ISO-8601 (`Z`/`+00:00`) and numeric epoch seconds/milliseconds (e.g., LevelDB
       `deletetime`/`edittime`), honestly labels RFC 3161 CMS verification status (never calling
       unverified timestamps "Trusted"), and honors default `redact=True`.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from starshield import __version__
from starshield.leveldb_log import SafeDiagnosticError, dumps_strict_json

_CASE_UUID_NAMESPACE = uuid.UUID("c45e57a5-541e-4d00-9f3a-57a5541e1d01")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

CASE_UCO_CONTEXT: Dict[str, str] = {
    "kb": "http://example.org/kb/",
    "case-investigation": "https://ontology.caseontology.org/case/investigation/",
    "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
    "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
    "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
    "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
    "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
}


def _kb_iri(kind: str, seed: str) -> str:
    return f"kb:{kind}-{uuid.uuid5(_CASE_UUID_NAMESPACE, f'{kind}:{seed}')}"


def _valid_sha256_or_none(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    return s if _SHA256_HEX_RE.match(s) else None


def _normalize_utc_timestamp(val: Any) -> str | None:
    """Strictly parse ISO-8601 UTC/offset strings or numeric epoch s/ms into canonical `YYYY-MM-DDTHH:MM:SSZ`."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        num = float(val)
        if not (1_000_000_000 <= num <= 4_102_444_800_000):
            return None
        sec = num / 1000.0 if num >= 100_000_000_000 else num
        try:
            dt = datetime.fromtimestamp(sec, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if not isinstance(val, str):
        return None
    raw = val.strip()
    if not raw or raw.startswith("[REDACTED") or raw.startswith("[OMITTED"):
        return None
    if raw.isdigit() and 9 <= len(raw) <= 14:
        return _normalize_utc_timestamp(int(raw))
    try:
        iso_s = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso_s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc.year < 1970 or dt_utc.year > 2150:
        return None
    if dt_utc.microsecond:
        frac = f"{dt_utc.microsecond:06d}".rstrip("0")
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%S.") + frac + "Z"
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_hash_facet_entry(seed_key: str, sha_hex: str) -> Dict[str, Any]:
    return {
        "@id": _kb_iri("hash", f"{seed_key}:sha256:{sha_hex}"),
        "@type": "uco-types:Hash",
        "uco-types:hashMethod": {"@type": "uco-vocabulary:HashNameVocab", "@value": "SHA256"},
        "uco-types:hashValue": {"@type": "xsd:hexBinary", "@value": sha_hex},
    }


def export_case_uco_jsonld(
    report: Dict[str, Any],
    *,
    redact: bool = True,
) -> Dict[str, Any]:
    """Export a StarShield evidence seal or forensic analysis report to CASE / UCO 1.3.0 JSON-LD."""
    if not isinstance(report, dict):
        raise SafeDiagnosticError("CASE/UCO export requires a JSON object report")

    graph: List[Dict[str, Any]] = []
    object_iris: List[str] = []

    is_velo_wrap = (
        report.get("container_format") == "VELOCIRAPTOR_COLLECTION_ZIP"
        and isinstance(report.get("seal_envelope"), dict)
    )
    seal_src: Dict[str, Any] = report["seal_envelope"] if is_velo_wrap else report
    completeness = str(
        report.get("collection_completeness")
        or seal_src.get("collection_completeness")
        or ""
    ).strip()
    completeness_warnings = (
        seal_src.get("completeness_warnings")
        if isinstance(seal_src.get("completeness_warnings"), list)
        else []
    )

    schema_ver = str(seal_src.get("schema_version") or "")
    envelope_sha = _valid_sha256_or_none(seal_src.get("envelope_sha256")) or _valid_sha256_or_none(report.get("sha256"))
    started_utc = _normalize_utc_timestamp(seal_src.get("sealed_started_utc"))
    completed_utc = _normalize_utc_timestamp(seal_src.get("sealed_completed_utc")) or started_utc

    if schema_ver == "starshield-evidence-seal/v1" and isinstance(seal_src.get("items"), list):
        valid_items = [it for it in seal_src["items"] if isinstance(it, dict)]
        sorted_items = sorted(
            valid_items,
            key=lambda x: (str(x.get("rel_path") or ""), str(x.get("sha256") or "").lower(), int(x.get("size_bytes") or 0)),
        )
        for idx, it in enumerate(sorted_items):
            sha = _valid_sha256_or_none(it.get("sha256"))
            rel = "[REDACTED_PATH]" if redact else str(it.get("rel_path") or f"item_{idx}")
            size_b = it.get("size_bytes") if (isinstance(it.get("size_bytes"), int) and not isinstance(it.get("size_bytes"), bool)) else None
            seed = f"seal:{idx}:{rel}:{sha or 'redacted'}:{size_b if size_b is not None else 'none'}"
            obj_iri = _kb_iri("observable-file", seed)
            object_iris.append(obj_iri)

            file_facet: Dict[str, Any] = {
                "@id": _kb_iri("file-facet", seed),
                "@type": "uco-observable:FileFacet",
                "uco-observable:fileName": rel.rsplit("/", 1)[-1],
                "uco-observable:filePath": rel,
            }
            if not redact and size_b is not None:
                file_facet["uco-observable:sizeInBytes"] = size_b
            mtime_norm = _normalize_utc_timestamp(it.get("mtime_utc"))
            if not redact and mtime_norm:
                file_facet["uco-observable:modifiedTime"] = {
                    "@type": "xsd:dateTime",
                    "@value": mtime_norm,
                }

            facets: List[Dict[str, Any]] = [file_facet]
            if not redact and (sha is not None or size_b is not None):
                content_facet: Dict[str, Any] = {
                    "@id": _kb_iri("content-facet", seed),
                    "@type": "uco-observable:ContentDataFacet",
                }
                if size_b is not None:
                    content_facet["uco-observable:sizeInBytes"] = size_b
                if sha is not None:
                    content_facet["uco-observable:hash"] = [_build_hash_facet_entry(seed, sha)]
                facets.append(content_facet)

            graph.append(
                {
                    "@id": obj_iri,
                    "@type": "uco-observable:ObservableObject",
                    "uco-core:description": (
                        f"Read-only sealed forensic artifact (pre/post invariant={bool(it.get('read_only_invariant'))})"
                    ),
                    "uco-core:hasFacet": facets,
                }
            )
    else:
        manifest = report.get("acquisition_manifest") if isinstance(report.get("acquisition_manifest"), dict) else report
        sha = (
            _valid_sha256_or_none(manifest.get("input_sha256"))
            or _valid_sha256_or_none(manifest.get("sha256"))
            or envelope_sha
        )
        raw_sz = manifest.get("input_byte_length") if "input_byte_length" in manifest else manifest.get("size_bytes")
        size_b = raw_sz if (isinstance(raw_sz, int) and not isinstance(raw_sz, bool) and raw_sz >= 0) else None
        raw_lbl = manifest.get("source_label") or manifest.get("artifact") or "artifact"
        label = "[REDACTED_ARTIFACT]" if redact else str(raw_lbl)
        if not started_utc:
            started_utc = _normalize_utc_timestamp(manifest.get("processed_utc"))
            completed_utc = started_utc

        seed = f"single:{label}:{sha or 'redacted'}:{size_b if size_b is not None else 'none'}"
        obj_iri = _kb_iri("observable-artifact", seed)
        object_iris.append(obj_iri)

        file_facet = {
            "@id": _kb_iri("file-facet", seed),
            "@type": "uco-observable:FileFacet",
            "uco-observable:fileName": label,
        }
        if not redact and size_b is not None:
            file_facet["uco-observable:sizeInBytes"] = size_b

        facets = [file_facet]
        if not redact and (sha is not None or size_b is not None):
            content_facet = {
                "@id": _kb_iri("content-facet", seed),
                "@type": "uco-observable:ContentDataFacet",
            }
            if size_b is not None:
                content_facet["uco-observable:sizeInBytes"] = size_b
            if sha is not None:
                content_facet["uco-observable:hash"] = [_build_hash_facet_entry(seed, sha)]
            facets.append(content_facet)

        graph.append(
            {
                "@id": obj_iri,
                "@type": "uco-observable:ObservableObject",
                "uco-core:description": f"StarShield read-only inspected artifact ({label})",
                "uco-core:hasFacet": facets,
            }
        )

    rfc_block = seal_src.get("rfc3161") if isinstance(seal_src.get("rfc3161"), dict) else None
    ed_block = seal_src.get("ed25519_signature") if isinstance(seal_src.get("ed25519_signature"), dict) else None

    if redact:
        action_desc = f"StarShield Forensics v{__version__} read-only acquisition & sealing (masked mode)"
    else:
        action_desc = (
            f"StarShield Forensics v{__version__} read-only acquisition & sealing"
            + (f" (envelope_sha256={envelope_sha})" if envelope_sha else "")
        )
    if completeness == "PARTIAL_INTERRUPTED_COLLECTION":
        warn_brief = "; ".join(str(w) for w in completeness_warnings[:3]) if completeness_warnings else "incomplete archive"
        action_desc += (
            f"; WARNING: collection_completeness=PARTIAL_INTERRUPTED_COLLECTION ({warn_brief})"
        )
    elif completeness == "COMPLETE_COLLECTION":
        action_desc += "; collection_completeness=COMPLETE_COLLECTION"
    if rfc_block and isinstance(rfc_block.get("verification"), dict):
        ver = rfc_block["verification"]
        gt = _normalize_utc_timestamp(ver.get("gen_time_utc"))
        if gt and not redact:
            cms_tag = "cms_verified" if ver.get("cms_signature_verified") is True else "cms_unverified"
            action_desc += f"; RFC 3161 genTime={gt} ({cms_tag})"
    if ed_block and ed_block.get("scheme"):
        action_desc += f"; signature={ed_block.get('scheme')}"

    action_seed = f"action:{envelope_sha or 'none'}:{len(object_iris)}:{'masked' if redact else (completed_utc or 'notime')}"
    action_node: Dict[str, Any] = {
        "@id": _kb_iri("investigative-action", action_seed),
        "@type": "case-investigation:InvestigativeAction",
        "uco-core:name": "starshield-read-only-forensic-seal",
        "uco-core:description": action_desc,
        "uco-action:result": [{"@id": iri} for iri in object_iris],
    }
    if not redact and started_utc:
        action_node["uco-action:startTime"] = {"@type": "xsd:dateTime", "@value": started_utc}
    if not redact and completed_utc:
        action_node["uco-action:endTime"] = {"@type": "xsd:dateTime", "@value": completed_utc}
    graph.append(action_node)

    return {
        "@context": dict(CASE_UCO_CONTEXT),
        "@graph": graph,
    }


def build_timesketch_events(
    report: Dict[str, Any],
    *,
    redact: bool = True,
) -> List[Dict[str, Any]]:
    """Build a list of Timesketch-compliant timeline event dicts from StarShield JSON reports."""
    if not isinstance(report, dict):
        raise SafeDiagnosticError("Timesketch JSONL export requires a JSON object report")

    events: List[Dict[str, Any]] = []

    def _emit(dt_raw: Any, desc: str, data_type: str, msg: str, extra: Dict[str, Any] | None = None) -> None:
        dt_utc = _normalize_utc_timestamp(dt_raw)
        if not dt_utc:
            return
        ev: Dict[str, Any] = {
            "message": msg,
            "datetime": dt_utc,
            "timestamp_desc": desc,
            "data_type": data_type,
            "starshield_tool_version": f"starshield-forensics/{__version__}",
            "starshield_masked_mode": redact,
        }
        if extra:
            ev.update(extra)
        events.append(ev)

    # 1. Evidence Seal Envelope events (including wrapped Velociraptor collection ZIP reports)
    is_velo_wrap = (
        report.get("container_format") == "VELOCIRAPTOR_COLLECTION_ZIP"
        and isinstance(report.get("seal_envelope"), dict)
    )
    seal_rep: Dict[str, Any] = report["seal_envelope"] if is_velo_wrap else report
    completeness = str(
        report.get("collection_completeness")
        or seal_rep.get("collection_completeness")
        or ""
    ).strip()

    if seal_rep.get("schema_version") == "starshield-evidence-seal/v1":
        env_sha = _valid_sha256_or_none(seal_rep.get("envelope_sha256"))
        extra_seal: Dict[str, Any] = {"file_count": seal_rep.get("file_count")}
        if completeness:
            extra_seal["collection_completeness"] = completeness
        if not redact and env_sha:
            extra_seal["envelope_sha256"] = env_sha
        _emit(
            seal_rep.get("sealed_completed_utc"),
            "Evidence Sealed",
            "starshield:evidence:seal",
            f"StarShield read-only evidence seal created (files={seal_rep.get('file_count')}, invariant={seal_rep.get('read_only_invariance_verified')})",
            extra_seal,
        )
        if completeness == "PARTIAL_INTERRUPTED_COLLECTION":
            warns = seal_rep.get("completeness_warnings") if isinstance(seal_rep.get("completeness_warnings"), list) else []
            warn_txt = "; ".join(str(w) for w in warns[:3]) if warns else "Velociraptor archive failed 4-gate completeness check"
            _emit(
                seal_rep.get("sealed_completed_utc") or seal_rep.get("sealed_started_utc"),
                "Collection Completeness Warning",
                "starshield:velociraptor:completeness_warning",
                f"WARNING: PARTIAL_INTERRUPTED_COLLECTION — {warn_txt}",
                {"collection_completeness": "PARTIAL_INTERRUPTED_COLLECTION"},
            )
        rfc = seal_rep.get("rfc3161")
        if isinstance(rfc, dict) and isinstance(rfc.get("verification"), dict):
            ver = rfc["verification"]
            imp_ok = ver.get("imprint_binding_verified") is True
            cms_ok = ver.get("cms_signature_verified") is True
            if imp_ok and cms_ok:
                ts_desc = "RFC 3161 Trusted Timestamp"
            elif imp_ok:
                ts_desc = "RFC 3161 Imprint-Bound genTime (CMS Unverified)"
            else:
                ts_desc = "RFC 3161 Unverified genTime"
            extra_rfc: Dict[str, Any] = {
                "imprint_binding_verified": bool(imp_ok),
                "cms_signature_verified": ver.get("cms_signature_verified"),
                "rfc3161_policy_oid": ver.get("policy_oid"),
            }
            if not redact:
                if env_sha:
                    extra_rfc["envelope_sha256"] = env_sha
                if ver.get("serial_number_hex"):
                    extra_rfc["rfc3161_serial_hex"] = ver.get("serial_number_hex")
            sha_label = f"{env_sha[:16]}..." if (not redact and env_sha) else "[OMITTED_IN_MASKED_MODE]"
            _emit(
                ver.get("gen_time_utc"),
                ts_desc,
                "starshield:evidence:rfc3161",
                f"{ts_desc} for envelope={sha_label} (imprint_verified={imp_ok}, cms_verified={ver.get('cms_signature_verified')})",
                extra_rfc,
            )
        if not redact:
            for it in seal_rep.get("items", []):
                if isinstance(it, dict) and it.get("mtime_utc"):
                    _emit(
                        it["mtime_utc"],
                        "File Modification Time",
                        "starshield:evidence:file_mtime",
                        f"Sealed file mtime: {it.get('rel_path')} ({it.get('size_bytes')} bytes)",
                        {"file_sha256": it.get("sha256"), "rel_path": it.get("rel_path")},
                    )

    # 2. Media Container (MP4/MOV) events (top-level or inside Velociraptor deep_upload_inspections)
    media_sources: List[Dict[str, Any]] = []
    media_top = report.get("media_container_analysis") if isinstance(report.get("media_container_analysis"), dict) else report
    if media_top.get("schema_version") == "starshield-media-container/v1":
        media_sources.append(media_top)
    for dinsp in report.get("deep_upload_inspections", []) if isinstance(report.get("deep_upload_inspections"), list) else []:
        if isinstance(dinsp, dict) and isinstance(dinsp.get("media_container_analysis"), dict):
            m_sub = dinsp["media_container_analysis"]
            if m_sub.get("schema_version") == "starshield-media-container/v1":
                media_sources.append(m_sub)

    for media_rep in media_sources:
        mvhd = media_rep.get("mvhd")
        lbl = "[REDACTED_MEDIA_LABEL]" if redact else str(media_rep.get("artifact") or "media")
        art_sha = _valid_sha256_or_none(media_rep.get("sha256"))
        extra_media = {"artifact_sha256": art_sha} if (not redact and art_sha) else {}
        if isinstance(mvhd, dict):
            _emit(
                mvhd.get("creation_time_utc"),
                "Media Container Creation Time",
                "starshield:media:mvhd_created",
                f"{media_rep.get('format')} mvhd creation timestamp for {lbl}",
                extra_media,
            )
            _emit(
                mvhd.get("modification_time_utc"),
                "Media Container Modification Time",
                "starshield:media:mvhd_modified",
                f"{media_rep.get('format')} mvhd modification timestamp for {lbl}",
                extra_media,
            )
        for trk in media_rep.get("track_timestamps", []):
            if isinstance(trk, dict):
                tid = trk.get("track_id")
                trk_extra = dict(extra_media)
                trk_extra["track_id"] = tid
                _emit(
                    trk.get("creation_time_utc"),
                    "Media Track Creation Time",
                    "starshield:media:tkhd_created",
                    f"{media_rep.get('format')} track {tid} creation timestamp for {lbl}",
                    trk_extra,
                )
                _emit(
                    trk.get("modification_time_utc"),
                    "Media Track Modification Time",
                    "starshield:media:tkhd_modified",
                    f"{media_rep.get('format')} track {tid} modification timestamp for {lbl}",
                    trk_extra,
                )

    # 3. LevelDB WAL / Store recovered records (supports wrapped CLI reports, raw dicts, and Velociraptor deep inspections)
    leveldb_sources: List[Dict[str, Any]] = []
    for key in ("leveldb_wal_analysis", "leveldb_store_analysis"):
        sub = report.get(key)
        if isinstance(sub, dict):
            leveldb_sources.append(sub)
    for dinsp in report.get("deep_upload_inspections", []) if isinstance(report.get("deep_upload_inspections"), list) else []:
        if isinstance(dinsp, dict) and isinstance(dinsp.get("leveldb_analysis"), dict):
            leveldb_sources.append(dinsp["leveldb_analysis"])
    if not leveldb_sources and isinstance(report.get("recovered_records"), list):
        leveldb_sources.append(report)

    for sub in leveldb_sources:
        for rec in sub.get("recovered_records", []):
            if not isinstance(rec, dict):
                continue
            seq_num = rec.get("leveldb_sequence_number", rec.get("sequence_number"))
            rec_state = rec.get("retention_state") or rec.get("status")
            if rec_state is None:
                rec_state = "UI_SOFT_DELETED" if rec.get("is_soft_deleted_in_ui") else "LIVE_ACTIVE"

            _emit(
                rec.get("composetime"),
                "Record Compose Time",
                "starshield:leveldb:record",
                f"LevelDB record seq={seq_num} state={rec_state}",
                {"leveldb_sequence_number": seq_num, "retention_state": rec_state},
            )
            _emit(
                rec.get("edittime"),
                "Record Edit Time",
                "starshield:leveldb:edit",
                f"LevelDB edited record seq={seq_num} state={rec_state}",
                {"leveldb_sequence_number": seq_num, "retention_state": rec_state},
            )
            _emit(
                rec.get("deletetime"),
                "Record Soft-Delete Time",
                "starshield:leveldb:soft_delete",
                f"LevelDB soft-deleted record seq={seq_num} state={rec_state}",
                {"leveldb_sequence_number": seq_num, "retention_state": rec_state},
            )

    events.sort(key=lambda e: (str(e.get("datetime", "")), str(e.get("data_type", "")), str(e.get("message", ""))))
    return events


def export_timesketch_jsonl(report: Dict[str, Any], *, redact: bool = True) -> str:
    """Serialize StarShield timeline events to strictly RFC 8259 Google Timesketch JSONL."""
    events = build_timesketch_events(report, redact=redact)
    return "\n".join(dumps_strict_json(ev, indent=None) for ev in events) + ("\n" if events else "")
