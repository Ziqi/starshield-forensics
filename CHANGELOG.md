<!-- SPDX-FileCopyrightText: 2026 Ziqi Xiao -->
<!-- SPDX-License-Identifier: MIT -->

# Changelog

All notable changes to `starshield-forensics` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), strict offline-by-default operation, and zero third-party runtime dependencies (`dependencies = []`, Python `>= 3.10` standard library only).

## [0.6.0] - 2026-12-21

### Added
- **In-Memory Streaming Velociraptor Collection ZIP 4-Gate Reconciler & Deep Router (`starshield/velo_ingest.py`, CLI `ingest-velo-zip`, MCP `starshield_ingest_velo_zip`):**
  - Streams offline Velociraptor collection ZIP archives strictly in memory (`0` disk extraction) with cross-platform percent-encoded path normalization (`uploads/auto/C%3A/...`, `uploads/ntfs/%5C%5C.%5CC%3A/...`, `results/*%2F*.json`, and Linux/macOS `%2Econfig`) while failing closed on zip-slip, decoded `..`/control characters, POSIX symlinks, AES-encrypted entries, and decompression bombs.
  - Enforces a 4-gate anti-truncation completeness audit (`collection_completeness_audit`):
    1. `collection_context.json` (`state == 2`, `total_uploaded_bytes == total_expected_uploaded_bytes`, `request.artifacts` / `artifacts_with_results`) and `log.json` (`ERROR` / `max_upload_bytes` truncation detection);
    2. `total_uploaded_files == len(uploads.json)` and per-file `file_size == uploaded_size == actual ZIP member uncompressed bytes`;
    3. Row conservation across `results/*All Matches Metadata*` (non-directory files) `== results/*Uploads*` `== uploads.json` to catch `SIGINT`-interrupted collections that still report `state == 2`;
    4. `Chrome.LocalStorage` / `Chrome.SessionStorage` LevelDB directory closure (`CURRENT` + `.log`/`.ldb`, flagging missing `MANIFEST-*` as metadata degradation).
  - Honestly downgrades incomplete archives to `PARTIAL_INTERRUPTED_COLLECTION` across the report, `starshield-evidence-seal/v1` envelope, and `export-case` / `export-timesketch` warnings while preserving byte-exact SHA-256 sealing.
  - Chains uploaded `%PDF-`, PNG/JPEG, WebP/MP4/MOV, and LevelDB `.ldb`/`.log` artifacts in memory, and extracts 89-country IBAN / 250-territory SWIFT / Luhn / ABA / RF / LEI / TRC-20 / EIP-55 check-digit IOCs from `Chrome.LocalStorage` & `Chrome.SessionStorage` result tables bound back to `Origin`, `Key`, and `Status` (`Live` vs `Deleted`).
- **Deep ISO 32000-1 PDF Revision, `/ObjStm` & Font/CMap Forensics (`starshield/_pdf_deep.py`, integrated into `inspect-pdf` & `starshield_inspect_pdf_tamper`):**
  - Traverses `/Prev` XRef chains, Annex F linearized XRef pairs, hybrid `/XRefStm` trailers, and `/Type /XRef` streams (including PNG Predictor `10..15` row reconstruction) to resolve and diff `Type-2 /ObjStm` compressed objects across incremental `%%EOF` revisions.
  - Classifies multi-revision PDFs into `NONE_SINGLE_REVISION`, `LINEARIZATION_ONLY`, `SIGNATURE_ADDITION` (exempting genuine `/FT /Sig` visible PAdES `/AP` appearance subtrees without excusing `/FT /Tx` form widgets or overwritten pre-existing objects), `METADATA_OR_ANNOT_ONLY`, `CONTENT_STREAM_OR_GLYPH_MUTATION`, or `ENCRYPTED_UNSUPPORTED`.
  - Tracks rendered character codes per font resource (`Tf` + recursive inline/indirect `/Page /Resources` closures) to surface `/Widths` out-of-range rendering (`GLYPH_OUTSIDE_WIDTHS_RANGE`), `/ToUnicode` CMap digit-remapping conflicts (`TOUNICODE_CMAP_CONFLICT`), and incremental font subset injections (`INCREMENTAL_FONT_SUBSET_INJECTION`).
- **Expanded 11-Tool Offline `stdio` MCP Server & Documentation Restructuring:**
  - Registered `starshield_ingest_velo_zip` as the 11th strictly offline read-only MCP tool (`11` tools total).
  - Slimmed root `README.md` and `README.zh-CN.md` (`<= 8 KB`) and moved full capability & CLI reference matrices to `docs/ARCHITECTURE_AND_CLI_REFERENCE.md`.
  - Added dual-theme geometric StarShield mark SVGs (`docs/assets/starshield-mark-dark.svg`, `docs/assets/starshield-mark-light.svg`) and `CLEANROOM_PROVENANCE.md`.

## [0.5.0] - 2026-12-14

### Added
- Offline tamper-evident evidence chain sealing (`seal`, `verify-seal`) with dual pre/post-read `SHA-256` invariance, ASN.1/DER `RFC 3161` `.tsq`/`.tsr` timestamping (offline by default; optional blind-hash HTTPS `--tsa-url` with public-IP anti-SSRF guards), and local OpenSSH `Ed25519` (`SSHSIG`) verification.
- Structural container inspection for RFC 9649 `RIFF/WebP` and ISO/IEC 14496-12 `MP4/MOV` (`inspect-media`, `starshield_inspect_media_container`).
- Standard forensic interchange exporters for `CASE / UCO 1.3.0 JSON-LD` (`export-case`) and `Google Timesketch JSONL` (`export-timesketch`).

## [0.4.1] - 2026-11-26

### Fixed
- Hardened missing active SSTable detection, MANIFEST-less `lost/` orphan handling, UTF-16 `0xFF` alignment edge cases, CLI subparser option abbreviation handling, and MCP framing guards.

## [0.4.0] - 2026-11-26

### Added
- Pure-stdlib Snappy `.ldb` SSTable block decompression, multi-record `MANIFEST-*` `VersionEdit` state-machine replay, and cross-level 4-state record reconciliation (`LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, `TOMBSTONED_HISTORICAL_RECOVERED`).
