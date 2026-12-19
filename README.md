# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/starshield-mark-light.svg"><img alt="StarShield" src="docs/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics` (`v0.5.0` — Offline LevelDB, Evidence Chain Sealing & Container Triage Toolkit)

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![OpenSSF Scorecard](https://img.shields.io/endpoint?url=https%3A%2F%2Fziqi.github.io%2Fstarshield%2Fscorecard.json)](https://github.com/Ziqi/starshield-forensics/actions/workflows/scorecard.yml)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)
[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![Featured in This Week in 4n6](https://img.shields.io/badge/Featured_in-This_Week_in_4n6_(Week_48)-0f766e)](https://thisweekin4n6.com/2026/11/29/week-48-2026/)
[![Forensic Focus Directory](https://img.shields.io/badge/Forensic_Focus-DFIR_Tool_Directory-1d4ed8)](https://www.forensicfocus.com/dfir-tool-directory/)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ziqi-starshield-forensics-7f069a09/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ziqi-starshield-forensics-7f069a09)

> **English** | **[简体中文 (`README.zh-CN.md`)](./README.zh-CN.md)**

> **Offline Read-Only Chromium & Electron LevelDB `.log` / Snappy `.ldb` SSTable / `MANIFEST` Carver, Tamper-Evident `RFC 3161` / `Ed25519` Evidence Sealer, PNG/JPEG/PDF/WebP/MP4 Container Structure Inspector, `CASE`/`Timesketch` Exporter, Check-Digit Verifier & Structural `MCP` Server**
>
> **Author:** [Ziqi Xiao](https://ziqi.github.io/starshield/) (`@Ziqi`) · **PyPI:** [`starshield-forensics 0.5.0`](https://pypi.org/project/starshield-forensics/) · **Homebrew:** [`Ziqi/tap/starshield-forensics`](https://github.com/Ziqi/homebrew-tap) · **Concept DOI:** [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804) *(currently resolves to archived `v0.3.7`)* · **License:** MIT (`REUSE 3.3`) · **Runtime:** Python >= 3.10 (stdlib only, strictly offline by default, zero LLM dependencies)
>
> **Community & Directory Recognition:** Featured in [**This Week in 4n6** (`Week 48 – 2026`, both *Articles/Posts* & *Software Releases*)](https://thisweekin4n6.com/2026/11/29/week-48-2026/) · Listed in the [**Forensic Focus** Official DFIR Tool Directory](https://www.forensicfocus.com/dfir-tool-directory/) · Upstream 1-bit Castagnoli `CRC32C` WAL verification report at [`google/dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · Verified on [`FLOSS/fund`](https://dir.floss.fund/)

---

## Focused Scope: Offline Endpoint & Evidentiary Pre-Screening

`starshield-forensics` is an **offline, read-only binary inspection, tamper-evident evidence sealing, and endpoint pre-screening toolkit** built with zero third-party runtime dependencies (`dependencies = []`) for digital forensics and incident response (DFIR) practitioners working on air-gapped jump hosts (all `<= v0.5.x` releases represent an independent, self-funded open-source engineering baseline):

1. **Corrupted or Compacted LevelDB `.log` + Snappy `.ldb` + `MANIFEST` Triage (`precheck`, `parse-leveldb-log` & `parse-leveldb-store`)**: Read-only compaction diagnostics, uncompacted write-ahead log (`.log`) carving, pure-stdlib Snappy (`.ldb`/`.sst`) SSTable block decompression, and multi-record `MANIFEST-*` `VersionEdit` state-machine replay for Chromium browsers (`Chrome`, `Edge`, `Brave` Local Storage & existing LevelDB-backed IndexedDB, WhatsApp Web, browser extensions) and **Electron desktop apps (`Microsoft Teams`, `Slack` Local Storage)**—enforcing Castagnoli CRC32C (`polynomial 0x82F63B78`, LevelDB `mask delta 0xA282EAD8`) block/frame quarantine and reconciling `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` records across compaction levels.
2. **Offline Tamper-Evident Evidence Chain Sealing, `RFC 3161` Timestamping & Standard Forensic Exporters (`seal`, `verify-seal`, `export-case` & `export-timesketch`)**: Dual pre/post-read `SHA-256` acquisition invariance (`O_RDONLY | O_NOFOLLOW`, rejecting symlinks/FIFOs), pure-stdlib ASN.1/DER `RFC 3161` `.tsq` generation & `.tsr` verification (strictly offline by default; explicit HTTPS `--tsa-url` with public-IP anti-SSRF protection transmits **only the 32-byte blind SHA-256 hash**, never evidence content), optional local OpenSSH `Ed25519` (`SSHSIG`, namespace `starshield-evidence-v1`) signing, and deterministic `CASE / UCO 1.3.0 JSON-LD` + `Google Timesketch JSONL` interchange exports. Honest two-layer verification: pure-stdlib `imprint_binding_verified` validates DER framing, SHA-256 `messageImprint`, and nonce binding; full X.509 CMS certificate-chain verification (`cms_signature_verified`) requires optional system `openssl ts -verify --tsa-ca-file`.
3. **PNG, JPEG, PDF, WebP & MP4/MOV Container Structure Inspection (`inspect-image`, `inspect-pdf` & `inspect-media`)**: Pure-stdlib structural parsing of RFC 2083 PNG chunk CRC32s (`IHDR`/`IDAT`/`IEND`/`iCCP`), ISO 10918 JPEG `APP2 ICC_PROFILE` / `APP13 (8BIM)`, ISO 32000 PDF incremental save revisions (`%%EOF`/`xref`/`startxref`, bounded `<= 16 MiB` `zlib` `/FlateDecode` `/Type /ObjStm` Info/XMP metadata, and `/JavaScript` `/Launch` `/EmbeddedFiles` cues), RFC 9649 `RIFF/WebP` (`VP8X`/`ICCP`/`EXIF`/`XMP `), and ISO/IEC 14496-12 `MP4/MOV` (`ftyp`/`mvhd`/`tkhd` Mac-epoch UTC timestamps, `udta/meta/ilst`, and Adobe XMP `uuid` boxes). Reports **container structure observations only** alongside mandatory benign OS-save, platform-transcoding, e-signature, and form-fill caveats—never pixel forgery or tamper authentication.
4. **Offline Identifier Check-Digit Syntax & Structural `MCP` Airlock (`starshield mcp` + `detokenize` + `shred-vault`)**: Mathematical check-digit and registry syntax verification (`ISO/IEC 7812` Luhn, 89-country `ISO 13616` IBAN Mod-97, 250-territory `ISO 9362` SWIFT/BIC, US ABA, `ISO 11649` RF, `ISO 17442` LEI, TRON TRC-20 Base58Check, and Ethereum EIP-55) to filter OCR or transcription typos. **Check-digit validation confirms mathematical syntax only; it does NOT indicate fraud or prove that a payment occurred.** `starshield mcp` exposes **10 strictly offline, read-only tools** (never exposing `--tsa-url` networking, private-key signing, `detokenize`, or `shred-vault`); its parse/triage tools withhold free-form prose by default and emit structural skeletons paired with local CLI `starshield detokenize` and `starshield shred-vault`.

All bundled fixtures in `samples/` and `starshield/data/`—plus the seeded 24-case evaluation suite in `benchmark/benchmark_suite.py` (`StarShield-Bench-24`)—are **100% clean-room specification test vectors** (`GBP 18,400.00`, ISO-13616 example IBANs `GB82WEST12345698765432` and `NO9386011117947`, Luhn test string `6200000000000005`). Zero real incident data or PII is included.

---

## Epistemic Tiers & Capability Boundary Matrix (`v0.5.0`)

Every output carries an explicit machine-readable epistemic tier:

- **`OBSERVED`**: Directly present in raw input bytes, chunk headers, or JSON fields (bound to physical WAL frame, SSTable block, or container offsets).
- **`DERIVED`**: Deterministically computed from raw input via standardized algorithms (Castagnoli CRC32C, ISO/IEC 7812 Luhn, ISO-13616 Mod-97, UTC delta arithmetic).
- **`INFERRED`**: Contextual triage lead requiring external corroboration; never asserted as standalone proof.
- **`UNKNOWN`**: Explicitly outside the evidentiary boundary of local client artifacts (e.g., records compacted and physically overwritten prior to acquisition).

| Module | Capability in `v0.5.0` | Epistemic Boundary & Current Limitations |
| :--- | :--- | :--- |
| **Zero-PII Storage Feasibility Gate** (`precheck`) | Scans Chromium & Electron LevelDB folders or `.log`/`.ldb` files offline (capped at `4,096` files), verifies `.log` WAL frames, `CURRENT`/`MANIFEST-*` pointers, and Snappy/raw `.ldb` SSTables (`0xdb4775248b80fb57`), and flags `.blob` directories, `0x02` Zstandard blocks, Blink `0xFF` headers, or 16-byte SQLite3 headers, emitting a deterministic `GO` / `PARTIAL` / `NO_GO_COMPACTED_OR_UNSUPPORTED` manifest with zero plaintext leakage. | *Emits `GO` on healthy `.log` and/or Snappy `.ldb` stores; downgrades to `PARTIAL` or `NO_GO_COMPACTED_OR_UNSUPPORTED` when Zstd (`0x02`) blocks, broken MANIFEST pointers, external `.blob` files, binary-only V8 payloads, or SQLite stores are present.* |
| **LevelDB `.log` WAL + Snappy `.ldb` SSTable + `MANIFEST` Reconciler** (`leveldb_log.py` & `leveldb_sstable.py`) | Parses 32 KiB `.log` frames (`FULL`/`FIRST`/`MIDDLE`/`LAST`), pure-stdlib Snappy (`0x01`) & raw (`0x00`) `.ldb` SSTable blocks (5-byte Castagnoli CRC32C trailers, Restart-Point prefix keys, 8-byte `InternalKey` tombstones), and multi-record `MANIFEST-*` `VersionEdit` logs, reconciling `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` JSON & LocalStorage KV text slices. | *Does not decompress Zstandard (`0x02`) SSTable blocks (`zstd_unsupported_blocks_count`), follow external `.blob` directories, deserialize binary-only Blink V8 `StructuredClone` AST primitives, or parse newly created Chrome 156+ SQLite-backed IndexedDB stores.* |
| **Exported Message JSON Triage** (`triage-json`) | Enumerates soft-deleted (`deletetime` / `deleted_ts` / `is_deleted`) and edited (`edittime` / `edited.ts`) JSON records across native Slack channel arrays (`[...]`), Microsoft Teams exports (`conversations[].MessageList`), and messaging JSON objects, extracting syntax-checked identifiers strictly per record. | *Cannot quantify records already compacted and physically evicted prior to acquisition.* |
| **Identifier Check-Digit Syntax** (`ioc_validators.py`) | Verifies ISO/IEC 7812 **Luhn**, all 89 SWIFT IBAN Registry country lengths (15–33 chars) + **Mod-97**, **250** ISO 3166-1 / `XK` SWIFT/BIC territory codes, UK Sort Code + Account pairs, **US ABA 3-7-1**, **ISO 11649 `RF`**, **ISO 17442 LEIs**, **TRON TRC-20** Base58Check, and **Ethereum EIP-55**. | *Confirms mathematical syntax only—never fraud or payment execution. Does not bundle proprietary Pay.UK Vocalink sort-code modulus weight tables.* |
| **PNG, JPEG, PDF, WebP & MP4/MOV Container Structure** (`image_containers.py`, `pdf_containers.py` & `media_containers.py`) | Verifies PNG `IHDR`/`IDAT`/`IEND` CRC32 + `iCCP` (`16 MiB` single-chunk / `32 MiB` cumulative cap), multi-chunk JPEG `APP2` `ICC_PROFILE` + `APP13` (`8BIM`), ISO 32000 PDF structural `%%EOF`/`xref`/`startxref` revisions + `/FlateDecode` `/Type /ObjStm` Info/XMP metadata, RFC 9649 `RIFF/WebP` (`VP8X`/`ICCP`/`EXIF`/`XMP `), and ISO BMFF `MP4/MOV` (`ftyp`/`mvhd`/`tkhd` UTC timestamps, `udta/meta/ilst`, Adobe XMP `uuid` boxes, bounded depth `<= 16`). | *Container structure observation only + benign caveats (OS resaves, messaging-platform transcoding, e-signatures, AcroForm fills, linearization); never detects pixel forgery or tamper.* |
| **Tamper-Evident Evidence Seal, `RFC 3161` & `CASE`/`Timesketch` Exporters** (`evidence_seal.py` & `exporters.py`) | Seals files/directories via dual pre/post-read `SHA-256` (`O_RDONLY \| O_NOFOLLOW`), builds/verifies canonical ASN.1/DER `RFC 3161` `.tsq`/`.tsr` (offline by default; explicit HTTPS `--tsa-url` sends only the 32-byte blind hash with public-IP anti-SSRF + no-redirect guards), supports local OpenSSH `Ed25519` (`SSHSIG`), and exports deterministic `CASE / UCO 1.3.0 JSON-LD` and `Timesketch JSONL`. | *Cryptographic sealing proves byte integrity from sealing time onward—not pre-acquisition authenticity. Pure-stdlib verification confirms DER structure, SHA-256 imprint, and nonce (`imprint_binding_verified`); full X.509 CMS chain verification requires system `openssl ts -verify --tsa-ca-file`.* |
| **Zero-Dependency Structural `MCP` Server** (`mcp_server.py` / `starshield mcp`) | Exposes **10** strictly offline, read-only deterministic tools (`starshield_demo`, `starshield_precheck_leveldb`, `starshield_parse_leveldb_log`, `starshield_parse_leveldb_store`, `starshield_triage_json`, `starshield_inspect_image_tamper`, `starshield_validate_financial_iocs`, `starshield_inspect_pdf_tamper`, `starshield_verify_seal`, `starshield_inspect_media_container`) over JSON-RPC 2.0 `stdio`. | *Not a prompt-injection filter: withholds raw prose in parse/triage tools; currency amounts and 2-letter IBAN/BIC country codes remain visible in structural tokens. `seal`, `--tsa-url`, private-key signing, `detokenize`, and `shred-vault` are never registered as MCP tools.* |
| **Local Session Token Vault & Shredder** (`pseudonymizer.py` & `cli.py`) | In-RAM by default; optional `--vault-file PATH` (`0600` `O_NOFOLLOW` atomic local JSON, e.g. Linux `/dev/shm` `tmpfs` or macOS `~/.starshield/vault.json`) + local CLI `starshield detokenize` (8-hex `session_tag` anti-collision check) + `starshield shred-vault` (verifies `starshield-token-vault/v1` header before `best-effort overwrite + unlink`). | *Same-host OS-permission-protected plaintext JSON lookup table (not hardware-separated isolation; Python stdlib has no native AEAD). `shred-vault` does NOT guarantee physical block erasure on SSD/NVMe or APFS/Btrfs/ZFS CoW volumes—prefer RAM-backed `tmpfs` where available.* |

### Browser & Desktop Storage Target Matrix

| Target Artifact / Application | Underlying Storage Format | `starshield-forensics v0.5.0` Support |
| :--- | :--- | :--- |
| **Chrome / Edge / Brave Local Storage & existing LevelDB IndexedDB** | LevelDB `.log` WAL + Snappy `.ldb` SSTables + `MANIFEST-*` | **Supported (`.log` + Snappy `.ldb` + `MANIFEST`)** via `precheck`, `parse-leveldb-log` & `parse-leveldb-store` |
| **WhatsApp Web, Microsoft Teams (Web/Electron Local Storage), Slack Local Storage, Browser Extensions (`Local Extension Settings`)** | LevelDB `.log` WAL & `.ldb` SSTables (`auto` / `generic-json`) | **Supported (`.log` + Snappy `.ldb`)** with UTF-8, odd/even-aligned UTF-16LE JSON & LocalStorage KV text carving plus `0x00` tombstone reconciliation |
| **Zstandard (`0x02`) SSTable Blocks, Binary-Only Blink V8 `StructuredClone` & External `.blob` Directories** | Zstd-compressed blocks / V8 binary AST (`0xFF`) / IndexedDB `.blob` | `precheck` & `parse-leveldb-store` report `zstd_unsupported_blocks_count`, `blink_v8_non_json_values_skipped`, and `external_blob_warning`; `v0.5.0` does **not** decompress Zstd (`0x02`), reconstruct `.blob` files, or deserialize binary-only V8 ASTs |
| **Chrome 156+ Newly Created IndexedDB Stores, VS Code / Cursor `state.vscdb`, Native Encrypted WhatsApp Desktop `messages.db`, Discord `SimpleCache`** | SQLite B-Tree / SQLCipher / Chromium `SimpleCache` | **Out of LevelDB scope** (`precheck` detects 16-byte `SQLite format 3\x00` headers for accurate routing; existing LevelDB stores remain in LevelDB, whereas newly created Chrome 156+ stores use SQLite — inspect SQLite stores with `sqlite3`) |

---

## Quick Tryout (`uvx`) & Installation (`pip` PEP 740 / `.pyz`)

```bash
# Instant zero-install clean-room showcase (fetches PyPI wheel directly, zero repo clone needed):
uvx --from starshield-forensics starshield demo

# Option A — Official PyPI package (with PEP 740 Sigstore digital attestations, zero dependencies):
pip install starshield-forensics
starshield demo

# Option A2 — macOS / Linux Homebrew Tap (isolated libexec formula, zero dependencies):
brew install Ziqi/tap/starshield-forensics && starshield demo

# Option B — Zero-install single-file zipapp (for air-gapped forensic VMs):
python3 starshield.pyz demo
python3 starshield.pyz precheck /path/to/readonly_chromium_idb_copy

# Option C — Clone & run the bundled < 16 KB corrupted LevelDB challenge + test & benchmark suites:
git clone https://github.com/Ziqi/starshield-forensics.git
cd starshield-forensics
python3 -m starshield precheck examples/corrupted_leveldb_challenge
python3 -m starshield parse-leveldb-store examples/corrupted_leveldb_challenge
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -W error tests/fuzz_parsers.py --stdlib --iterations 3000
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/benchmark_suite.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify_cross_tool_forensics.py
```

See [`examples/README.md`](./examples/README.md) for a walkthrough of the deterministic `1,996`-byte corrupted `.log + .ldb + MANIFEST` challenge bundle (`examples/corrupted_leveldb_challenge`).

### AI Agent Integration (`starshield mcp`) & Two Output Masking Modes

Mount the 10 strictly offline read-only inspection tools over JSON-RPC 2.0 `stdio` (omit `--vault-file` for purely in-RAM sessions, or choose a platform-appropriate `0600` local vault path):

- **Linux (`tmpfs` RAM disk):**
```json
{
  "mcpServers": {
    "starshield-forensics": {
      "command": "uvx",
      "args": ["--from", "starshield-forensics==0.5.0", "starshield", "--vault-file", "/dev/shm/starshield_vault.json", "mcp"]
    }
  }
}
```

- **macOS (private `0700` user directory — macOS has no `/dev/shm`):**
```json
{
  "mcpServers": {
    "starshield-forensics": {
      "command": "uvx",
      "args": ["--from", "starshield-forensics==0.5.0", "starshield", "--vault-file", "/Users/<you>/.starshield/vault.json", "mcp"]
    }
  }
}
```

`starshield-forensics` implements **two distinct masking modes**—do not conflate them:

1. **Mode A — Keyed Ephemeral HMAC Mode (Default CLI commands & `starshield_demo`)**: Replaces identifiers with per-run `[REDACTED_HMAC:<12-hex>]` digests; CLI replaces prose with `[REDACTED_CONTENT]` (and MCP `starshield_demo` replaces prose with `[WITHHELD_IN_STRUCTURAL_MCP_MODE — free-form prose withheld by default]`).
   ```json
   {
     "epistemic_tier": "OBSERVED",
     "schema_detected": "chatsvc",
     "leveldb_batch_byte_offset": 397,
     "leveldb_batch_sequence_number": 1002,
     "leveldb_sequence_number": 1002,
     "is_soft_deleted_in_ui": true,
     "sender_mri": "[REDACTED_HMAC:1b71a34908e1]",
     "cached_content": "[REDACTED_CONTENT]",
     "extracted_iocs": {
       "luhn_validated_cards": ["[REDACTED_HMAC:3ec5f5677098]"],
       "mod97_validated_ibans": ["[REDACTED_HMAC:4dad6b1cc0be]", "[REDACTED_HMAC:f21864d3e75c]"]
     }
   }
   ```
2. **Mode B — Session-Tagged Structural Skeleton Mode (`starshield mcp` `parse_leveldb_log` / `parse_leveldb_store` / `triage_json`, and CLI `--pseudonymize` / `--vault-file`)**: Withholds free-form prose (`[WITHHELD_IN_STRUCTURAL_MCP_MODE — free-form prose withheld by default]`) and assigns order-preserving 8-hex session tokens (vault loader & `detokenize` remain compatible with 4..8-hex session tags; past 10,000 entries per category, tokens fall back to one-way `<..._OVR_HMAC12>` markers omitted from the vault). **Explicit visibility boundary:** `extracted_currency_amounts` (e.g. `USD 9,500.00`) and 2-letter ISO country codes inside `<IBAN_GB_9F3AC41D_01>` / `<BIC_GB_9F3AC41D_01>` are **not** hidden by this airlock (`starshield_validate_financial_iocs` returns both `validated_iocs` HMAC digests and `order_preserving_iocs` tokens alongside `validation_scope_note`).
   ```json
   {
     "epistemic_tier": "OBSERVED",
     "schema_detected": "chatsvc",
     "sender_mri": "<ENTITY_9F3AC41D_01>",
     "cached_plaintext": "[WITHHELD_IN_STRUCTURAL_MCP_MODE — free-form prose withheld by default]",
     "extracted_currency_amounts": ["USD 9,500.00"],
     "extracted_iocs": {
       "mod97_validated_ibans": ["<IBAN_GB_9F3AC41D_01>"]
     }
   }
   ```

### CLI Subcommands (`starshield [--version] [--unredacted] [--pseudonymize] [--vault-file PATH] [--vault-overwrite] [--max-mb 64] [--hmac-digest {sha256,sha384,blake2b}] [--hmac-key-file PATH] <subcommand>`)

| Subcommand | Input Artifact | Output JSON Summary |
| :--- | :--- | :--- |
| `demo` | Built-in synthetic fixtures | Runs clean-room WAL, Snappy `.ldb` SSTable, JSON, PNG/JPEG/WebP/MP4 container, RFC 3161 seal, CASE/Timesketch, and check-digit showcase (Mode A HMAC) |
| `precheck <path> [--schema ...]` | Chromium folder or `.log`/`.ldb` | Zero-PII `GO` / `PARTIAL` / `NO_GO_COMPACTED_OR_UNSUPPORTED` feasibility check |
| `parse-leveldb-log <file.log> [--schema ...]` | Chromium LevelDB `.log` WAL | Physical block CRC32C status, byte-offset-bound carved records, and syntax-checked IOCs |
| `parse-leveldb-store <dir_or_file> [--schema ...]` | LevelDB folder (`MANIFEST`+`.ldb`+`.log`) or `.ldb` | Reconciles `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` records across Snappy SSTables & WAL |
| `triage-json <export.json> [--schema ...]` | Exported messaging JSON | Soft-deleted & edited records + per-record syntax-checked IOCs |
| `inspect-image <image.png\|jpg>` | PNG or JPEG file | Chunk/marker integrity, ICC (`acsp`) header fields, `8BIM`, and benign caveats |
| `inspect-pdf <document.pdf>` | Local PDF file | Incremental save revisions (`%%EOF`/`xref`/`startxref`), `/ObjStm` Info/XMP cues, and benign caveats |
| `inspect-media <file.webp\|mp4\|mov>` | WebP, MP4, or MOV file | Structural `VP8X`/`ICCP`/`XMP `, `ftyp`/`mvhd`/`tkhd` UTC timestamps, encoder cues, and benign transcoding caveats |
| `seal <file_or_dir> --output <seal.json> [--allow-overwrite] [--no-offline-tsq] [--tsa-url digicert\|freetsa\|https://...] [--ed25519-key KEY]` | Read-only evidence file or directory | Writes canonical verifiable `0600` envelope to `--output` (always use `--output` for later `verify-seal`; default stdout is a masked preview) with dual SHA-256, offline `.tsq` (or blind-hash HTTPS `.tsr`), and optional OpenSSH `Ed25519` signature |
| `verify-seal <seal.json> [--target PATH] [--tsr-file FILE] [--tsa-ca-file CA] [--tsa-untrusted-chain FILE] [--allowed-signers FILE --signer-identity ID]` | `starshield-evidence-seal/v1` envelope | Recomputes canonical root hash, checks live disk files, verifies RFC 3161 imprint/nonce (plus optional fail-closed OpenSSL X.509 CMS) & Ed25519 signature (exit `0` pass / `1` fail) |
| `export-case <report.json> [--output FILE] [--allow-overwrite]` | StarShield seal or triage JSON | Deterministic `CASE / UCO 1.3.0 JSON-LD` graph (UUIDv5 IRIs, masked by default) |
| `export-timesketch <report.json> [--output FILE] [--allow-overwrite]` | StarShield seal, media, or LevelDB JSON | Chronological `Google Timesketch JSONL` events (`message`, `datetime`, `timestamp_desc`, `data_type`) |
| `corroborate-timestamps <events.json>` | Timezone-aware UTC pairs | Monotonicity verification, clock-skew bounds, and edge-node frequency summary |
| `summarize-linguistics <chat.json>` | Chat transcript JSON | Descriptive utterance-length & punctuation distribution (`N >= 30` guardrailed) |
| `detokenize --vault <vault.json> [--input ...]` | Draft with `<IBAN_GB_9F3A0011_01>` tokens | Local CLI restoration enforcing 8-hex (4–8 hex compatible) `session_tag` anti-collision check |
| `shred-vault --vault <vault.json>` | Local `0600` token vault JSON | Best-effort 2-pass (`urandom` + `0x00` + `fsync`) logical overwrite + unlink (prefer `/dev/shm`) |
| `mcp` | JSON-RPC 2.0 `stdio` stream | Strictly offline read-only MCP server exposing 10 deterministic tools |

---

## Cryptographic Release Verification & Bit-for-Bit Reproducibility (`v0.5.0`)

Each official release builds all distributions directly from checked-out tag source on isolated GitHub Actions runners (`starshield-forensics-0.5.0.spdx.json`):
1. **`starshield.pyz`, `.whl` & `.tar.gz` (`sdist`):** Deterministically built from checked-out tag source in GitHub Actions (with zero host UID/uname metadata and gated on green CI), dual-verified bit-for-bit against the maintainer's offline OpenSSH `Ed25519` signature (`SHA256SUMS.sig` + [`KEYS.pub`](./KEYS.pub)), attested with isolated **SLSA Build Level 3** provenance (`multiple.intoto.jsonl` via `slsa-framework/slsa-github-generator`) and Sigstore (`Fulcio` + `Rekor`) at [`/attestations`](https://github.com/Ziqi/starshield-forensics/attestations), and published via **PyPI Trusted Publisher PEP 740**;
2. **SPDX 2.3 SBOM (`starshield-forensics-0.5.0.spdx.json`):** Records SHA-256 digests across `starshield.pyz`, `.whl`, and `.tar.gz` and is Sigstore-attested in CI.

```bash
# 1. Verify Sigstore X.509 + Rekor build & SBOM attestations via GitHub CLI:
gh attestation verify starshield.pyz -R Ziqi/starshield-forensics

# 2. Verify isolated SLSA Build Level 3 provenance (.intoto.jsonl):
slsa-verifier verify-artifact starshield.pyz \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/Ziqi/starshield-forensics

# 3. Offline verification using standard OpenSSH (>=8.2p1) & SHA256SUMS:
ssh-keygen -Y verify -f KEYS.pub -I "2196305+Ziqi@users.noreply.github.com" -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS

# 4. Rebuild pyz, wheel, sdist & SPDX 2.3 SBOM from source and verify version & digest parity:
python3 scripts/build_reproducible.py --all-dists --dist-dir dist --verify
python3 scripts/generate_spdx_sbom.py --verify
```

---

## Governance, Cross-Tool Verification & Security Reporting

- **Cross-Tool & Specification Test Harness (`611` Vectors):** [`scripts/verify_cross_tool_forensics.py`](./scripts/verify_cross_tool_forensics.py) (`13` external differential vectors against Google `dfindexeddb` and `Pillow` when installed via `--require-external`, plus `598` specification and check-digit/registry vectors; reports `STANDALONE SELF-CHECK ONLY` when external libraries are absent)
- **Security Insights & Licensing:** [`SECURITY-INSIGHTS.yml`](./SECURITY-INSIGHTS.yml) · [`SECURITY.md`](./SECURITY.md) · [`REUSE.toml`](./REUSE.toml) · **Concept DOI:** [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804) *(currently resolves to archived `v0.3.7`: `10.5281/zenodo.24156262`)*
- **Security Assurance Case & Scope Boundaries:** [`SECURITY_ASSURANCE_CASE.md`](./SECURITY_ASSURANCE_CASE.md)
- **Private Vulnerability Reporting (48h Ack SLA):** [`SECURITY.md`](./SECURITY.md) · [GitHub Private Vulnerability Reporting](https://github.com/Ziqi/starshield-forensics/security/advisories/new)
- **Governance & Contribution Standards:** [`GOVERNANCE.md`](./GOVERNANCE.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
- **Author:** **Ziqi Xiao** (`@Ziqi`) — [Documentation Portal](https://ziqi.github.io/starshield/) · [GitHub Issues](https://github.com/Ziqi/starshield-forensics/issues)
