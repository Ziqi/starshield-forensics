<!-- SPDX-FileCopyrightText: 2026 Ziqi Xiao -->
<!-- SPDX-License-Identifier: MIT -->

# Architecture, Capability Boundaries & CLI/MCP Reference (`v0.6.0`)

`starshield-forensics` is a strictly offline-by-default, read-only digital forensics, container structure, and evidence-sealing toolkit written in pure Python `>= 3.10` standard library (`dependencies = []`). For the normative byte-level Chromium IndexedDB LevelDB & Blink wire format contract and reproducible 20-vector verifier, see [`specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`](./specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md) ([DOI: `10.5281/zenodo.25553596`](https://doi.org/10.5281/zenodo.25553596)) and [`specs/verify_indexeddb_spec_vectors.py`](./specs/verify_indexeddb_spec_vectors.py).

---

## 1. Epistemic Tiers & Capability Boundary Matrix

Every analytical output carries an explicit machine-readable epistemic tier:
- **`OBSERVED`**: Directly present in raw input bytes, chunk headers, or JSON fields (bound to physical WAL frame, SSTable block, or container offsets).
- **`DERIVED`**: Deterministically computed from raw input via standardized algorithms (Castagnoli CRC32C, ISO/IEC 7812 Luhn, ISO-13616 Mod-97, RFC 3161 DER imprint verification).
- **`INFERRED`**: Contextual triage lead requiring external corroboration; never asserted as standalone proof.
- **`UNKNOWN`**: Explicitly outside the evidentiary boundary of local client artifacts (e.g., records compacted and overwritten prior to acquisition).

| Module | Capability in `v0.6.0` | Epistemic Boundary & Current Limitations |
| :--- | :--- | :--- |
| **Velociraptor Offline Collection ZIP Reconciler** (`velo_ingest.py` / `ingest-velo-zip`) | Streams Velociraptor collection ZIPs strictly in memory (`0` disk extraction), unquotes cross-platform `uploads/auto/C%3A/...`, `uploads/ntfs/%5C%5C.%5CC%3A/...`, `results/*%2F*.json`, and POSIX `%2Econfig` paths while blocking `..`/symlinks/AES/zip-bombs, enforces a 4-gate completeness audit (`collection_context.json`, `uploads.json` byte parity, `All Matches Metadata == Uploads == uploads.json` `SIGINT` conservation, and `Chrome.LocalStorage` store closure), chains PDF/image/media/LevelDB sub-engines and check-digit IOCs, and emits a `starshield-evidence-seal/v1` envelope. | *Incomplete or `SIGINT`-interrupted archives still seal existing member hashes, honestly downgrading `collection_completeness` to `PARTIAL_INTERRUPTED_COLLECTION` across seal, CASE, and Timesketch outputs. Encrypted/AES ZIPs are rejected in zero-dependency stdlib mode.* |
| **Deep PDF Incremental Revision, `/ObjStm` & CMap Inspector** (`pdf_containers.py` & `_pdf_deep.py`) | Traverses `/Prev` XRef chains, Annex F linearized pairs, hybrid `/XRefStm`, and `/Type /XRef` streams (with PNG Predictor `10..15` decoding) to diff `Type-2 /ObjStm` compressed objects across `%%EOF` revisions (`SIGNATURE_ADDITION`, `LINEARIZATION_ONLY`, `METADATA_OR_ANNOT_ONLY`, `CONTENT_STREAM_OR_GLYPH_MUTATION`, `ENCRYPTED_UNSUPPORTED`) and detects `/ToUnicode` CMap digit remapping (`TOUNICODE_CMAP_CONFLICT`), `/Widths` range anomalies, and incremental font subset injections. | *Container structure and object-revision observation only; does not perform OCR/visual rendering or decrypt `/Encrypt` password/certificate streams (`ENCRYPTED_UNSUPPORTED`). Always pair structural cues with benign e-signature and form-fill caveats.* |
| **Zero-PII Storage Feasibility Gate** (`precheck`) | Scans Chromium & Electron LevelDB folders or `.log`/`.ldb` files offline (capped at `4,096` files), checks `.log` WAL frames, `CURRENT`/`MANIFEST-*` pointers, and Snappy/raw `.ldb` SSTables (`0xdb4775248b80fb57`), and flags `.blob` directories, `0x02` Zstandard blocks, Blink `0xFF` headers, or 16-byte SQLite3 headers (`GO` / `PARTIAL` / `NO_GO_COMPACTED_OR_UNSUPPORTED`). | *Routes 16-byte `SQLite format 3\x00` files (such as newly created Chrome 156+ IndexedDB stores) away from LevelDB parsers (`NO_GO_COMPACTED_OR_UNSUPPORTED`). Does not parse SQLite databases.* |
| **LevelDB `.log` WAL + Snappy `.ldb` SSTable + `MANIFEST` Reconciler** (`leveldb_log.py` & `leveldb_sstable.py`) | Parses 32 KiB `.log` frames (`FULL`/`FIRST`/`MIDDLE`/`LAST`), pure-stdlib Snappy (`0x01`) & raw (`0x00`) `.ldb` SSTable blocks (Castagnoli CRC32C `0x82F63B78` + `0xA282EAD8` mask), and `MANIFEST-*` `VersionEdit` logs, reconciling `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` records. | *Does not decompress Zstandard (`0x02`) SSTable blocks, reconstruct external `.blob` directories, deserialize binary-only Blink V8 `StructuredClone` AST primitives, or parse SQLite stores.* |
| **PNG, JPEG, WebP & MP4/MOV Container Structure** (`image_containers.py` & `media_containers.py`) | Verifies PNG `IHDR`/`IDAT`/`IEND` CRC32 + `iCCP`, multi-chunk JPEG `APP2 ICC_PROFILE` + `APP13` (`8BIM`), RFC 9649 `RIFF/WebP` (`VP8X`/`ICCP`/`EXIF`/`XMP `), and ISO BMFF `MP4/MOV` (`ftyp`/`mvhd`/`tkhd` Mac-epoch UTC timestamps, `udta/meta/ilst`, Adobe XMP `uuid` boxes). | *Container structure observation only alongside benign OS-resave and platform-transcoding caveats—never pixel forgery proof.* |
| **Tamper-Evident Evidence Seal, `RFC 3161` & `CASE`/`Timesketch` Exporters** (`evidence_seal.py` & `exporters.py`) | Dual pre/post-read `SHA-256` (`O_RDONLY \| O_NOFOLLOW`), pure-stdlib ASN.1/DER `RFC 3161` `.tsq`/`.tsr` (offline by default; explicit HTTPS `--tsa-url` sends only the 32-byte blind hash with public-IP anti-SSRF guards), local OpenSSH `Ed25519` (`SSHSIG`), and deterministic `CASE / UCO 1.3.0 JSON-LD` + `Google Timesketch JSONL` exports. | *Attests byte integrity from sealing time onward only. Pure-stdlib verification confirms DER framing, SHA-256 imprint, and nonce (`imprint_binding_verified`); X.509 CMS chain verification requires system `openssl ts -verify --tsa-ca-file`.* |
| **Identifier Check-Digit Syntax & 11-Tool `MCP` Airlock** (`ioc_validators.py`, `mcp_server.py`, `pseudonymizer.py`) | Offline check-digit verification for ISO/IEC 7812 Luhn, 89-country ISO 13616 IBAN Mod-97, 250-territory ISO 9362 SWIFT/BIC, UK Sort Code + Account pairs, US ABA 3-7-1, ISO 11649 RF, ISO 17442 LEI, TRON TRC-20 Base58Check, and Ethereum EIP-55; 11 read-only MCP tools over JSON-RPC 2.0 `stdio`. | *Confirms mathematical syntax only—never fraud or payment execution. `seal`, `--tsa-url`, private-key signing, `detokenize`, and `shred-vault` are never exposed over MCP.* |

---

## 2. Browser & Desktop Storage Target Matrix

| Target Artifact / Application | Underlying Storage Format | `starshield-forensics v0.6.0` Support |
| :--- | :--- | :--- |
| **Velociraptor Offline Collection Archives (`.zip`)** | ZIP (`collection_context.json`, `uploads.json`, `results/*.json*`, `uploads/<accessor>/...`) | **Supported (`ingest-velo-zip` & `starshield_ingest_velo_zip`)**: in-memory streaming, 4-gate completeness check, cross-platform `%3A`/`%5C`/`%2E` unquoting, chained PDF/image/media/LevelDB & browser IOC triage |
| **Chrome / Edge / Brave Local Storage, Session Storage & existing LevelDB IndexedDB** | LevelDB `.log` WAL + Snappy `.ldb` SSTables + `MANIFEST-*` | **Supported (`.log` + Snappy `.ldb` + `MANIFEST`)** via `precheck`, `parse-leveldb-log`, `parse-leveldb-store`, and `ingest-velo-zip` |
| **WhatsApp Web, Microsoft Teams (Web/Electron Local Storage), Slack Local Storage, Browser Extensions** | LevelDB `.log` WAL & `.ldb` SSTables (`auto` / `generic-json`) | **Supported (`.log` + Snappy `.ldb`)** with UTF-8/UTF-16LE JSON & LocalStorage KV carving and `0x00` tombstone reconciliation |
| **Zstandard (`0x02`) SSTable Blocks, Binary-Only V8 `StructuredClone` & `.blob` Directories** | Zstd blocks / V8 binary AST (`0xFF`) / IndexedDB `.blob` | Explicitly counted (`zstd_unsupported_blocks_count`, `blink_v8_non_json_values_skipped`, `external_blob_warning`); not decompressed or deserialized |
| **Chrome 156+ Newly Created IndexedDB Stores, VS Code `state.vscdb`, SQLCipher Databases** | SQLite B-Tree / SQLCipher | **Out of LevelDB scope** (`precheck` detects 16-byte `SQLite format 3\x00` headers for accurate routing; inspect SQLite files with dedicated SQLite tools) |

---

## 3. Two Output Masking Modes

1. **Mode A — Keyed Ephemeral HMAC Mode (Default CLI commands & `starshield_demo`)**: Replaces identifiers, paths, and metadata strings with per-run `[REDACTED_HMAC:<12-hex>]` digests and suppresses free-form prose (`[REDACTED_CONTENT]`), exact byte lengths, timestamps, and raw SHA-256 digests on stdout.
2. **Mode B — Session-Tagged Structural Skeleton Mode (`starshield mcp` & CLI `--pseudonymize` / `--vault-file`)**: Withholds free-form prose (`[WITHHELD_IN_STRUCTURAL_MCP_MODE — free-form prose withheld by default]`) and assigns order-preserving 8-hex session tokens (`<IBAN_GB_9F3AC41D_01>`, `<ORIGIN_9F3AC41D_01>`, `<ENTITY_9F3AC41D_01>`) restorable locally via `starshield detokenize --vault <vault.json>` and erasable via `starshield shred-vault --vault <vault.json>`. Numeric currency amounts (`GBP 18,400.00`) and 2-letter ISO country codes in `<IBAN_CC_...>` / `<BIC_CC_...>` remain visible by design.

---

## 4. CLI Subcommands (`starshield [global flags] <subcommand>`)

Global flags: `[--version] [--unredacted] [--pseudonymize] [--vault-file PATH] [--vault-overwrite] [--max-mb 64] [--hmac-digest {sha256,sha384,blake2b}] [--hmac-key-file PATH]`

| Subcommand | Input Artifact | Output JSON Summary |
| :--- | :--- | :--- |
| `demo` | Built-in synthetic fixtures | Clean-room LevelDB `.log`/`.ldb`, JSON, PNG/JPEG/WebP/MP4, RFC 3161 seal, CASE/Timesketch, and check-digit showcase |
| `ingest-velo-zip <collection.zip> [--output FILE] [--allow-overwrite] [--tsr-file TSR] [--ed25519-key KEY]` | Velociraptor offline `.zip` | In-memory 4-gate completeness audit (`COMPLETE_COLLECTION` vs `PARTIAL_INTERRUPTED_COLLECTION`), PDF/image/media/LevelDB & browser IOC chaining, and `starshield-evidence-seal/v1` envelope |
| `precheck <path> [--schema ...]` | Chromium folder or `.log`/`.ldb` | Zero-PII `GO` / `PARTIAL` / `NO_GO_COMPACTED_OR_UNSUPPORTED` feasibility check |
| `parse-leveldb-log <file.log> [--schema ...]` | LevelDB `.log` WAL | 32 KiB physical block CRC32C status, byte-offset-bound carved records, and syntax-checked IOCs |
| `parse-leveldb-store <dir_or_file> [--schema ...]` | LevelDB folder or `.ldb` | Reconciles `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` records |
| `triage-json <export.json> [--schema ...]` | Exported messaging JSON | Soft-deleted & edited records + per-record syntax-checked IOCs |
| `inspect-pdf <document.pdf>` | Local PDF file | Incremental `%%EOF` / `/Type /XRef` / `Type-2 /ObjStm` revision diffs, PAdES `/AP` exemptions, `/ToUnicode` CMap & `/Widths` font forensics |
| `inspect-image <image.png\|jpg>` | PNG or JPEG file | Chunk/marker integrity, ICC (`acsp`) header fields, `8BIM`, and benign caveats |
| `inspect-media <file.webp\|mp4\|mov>` | WebP, MP4, or MOV file | Structural `VP8X`/`ICCP`/`XMP `, `ftyp`/`mvhd`/`tkhd` UTC timestamps, and encoder cues |
| `seal <file_or_dir> --output <seal.json> [...]` | Read-only file or directory | Canonical verifiable `0600` `starshield-evidence-seal/v1` envelope with dual SHA-256, `.tsq`/`.tsr`, and optional Ed25519 |
| `verify-seal <seal.json> [--target PATH] [...]` | Seal envelope JSON | Recomputes canonical root hash, checks disk files, verifies RFC 3161 imprint/nonce (+ optional OpenSSL CMS) & Ed25519 |
| `export-case <report.json> [--output FILE]` | Seal or `ingest-velo-zip` JSON | Deterministic `CASE / UCO 1.3.0 JSON-LD` graph (propagating `PARTIAL_INTERRUPTED_COLLECTION` warnings) |
| `export-timesketch <report.json> [--output FILE]` | Seal, media, LevelDB, or Velo JSON | Chronological `Google Timesketch JSONL` events (including Velociraptor completeness warnings & embedded media/LevelDB events) |
| `corroborate-timestamps <events.json>` | Timezone-aware UTC pairs | Monotonicity verification, clock-skew bounds, and edge-node frequency summary |
| `summarize-linguistics <chat.json>` | Chat transcript JSON | Descriptive utterance-length & punctuation distribution (`N >= 30` guardrailed) |
| `detokenize --vault <vault.json> [--input ...]` | Tokenized text/JSON | Restores `<CATEGORY_XXXXXXXX_NN>` placeholders locally enforcing 8-hex `session_tag` match |
| `shred-vault --vault <vault.json>` | Local `0600` vault JSON | Best-effort 2-pass (`urandom` + `0x00` + `fsync`) logical overwrite + unlink (prefer `/dev/shm`) |
| `mcp` | JSON-RPC 2.0 `stdio` | Offline read-only MCP server exposing 11 deterministic tools |
