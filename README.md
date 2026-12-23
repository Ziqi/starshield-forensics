# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/starshield-mark-light.svg"><img alt="StarShield" src="docs/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics` (`v0.6.0`)

[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)

> **English** | **[简体中文 (`README.zh-CN.md`)](./README.zh-CN.md)** · **Docs:** <https://ziqi.github.io/starshield/> · **Full Reference:** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · **IndexedDB Binary Format Spec (`v1.0`):** [`docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`](./docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md) ([DOI: `10.5281/zenodo.25553596`](https://doi.org/10.5281/zenodo.25553596))

**Catch silently truncated Velociraptor offline collection ZIPs, `/ObjStm`-rewritten PDFs, and tombstoned Chromium/Electron LevelDB records completely offline—zero disk extraction, zero third-party dependencies (`Python >= 3.10` stdlib only), and `RFC 3161` / `Ed25519` tamper-evident sealing.**

```bash
uvx --from starshield-forensics starshield --pseudonymize ingest-velo-zip Collection_ENDPOINT01.zip --tsr-file seal.tsr
```

```text
collection_completeness : PARTIAL_INTERRUPTED_COLLECTION  [Gate 3 SIGINT drop: All Matches Metadata=5 != Uploads=3]
gate1_context_and_logs  : state=2 (exit 0 deceptive!) | gate2_byte_parity: 3/3 ZIP members match file_size
gate4_leveldb_closure   : Chrome/Local Storage/leveldb CURRENT + 000005.ldb OK (MANIFEST-* missing -> metadata_degraded)
deep_upload[0] PDF      : uploads/auto/C:/.../INV-2026.pdf -> 2 %%EOF revs | CONTENT_STREAM_OR_GLYPH_MUTATION (/ObjStm + TOUNICODE_CMAP_CONFLICT)
deep_upload[1] LevelDB  : uploads/auto/C:/.../000005.ldb   -> Snappy CRC32C OK | 1 TOMBSTONED_HISTORICAL_RECOVERED record
ioc_finding[0] Browser  : Status=Deleted | Origin=<ORIGIN_9F3AC41D_01> | Key=<KEY_9F3AC41D_01> | GBP 18,400.00 -> <IBAN_GB_9F3AC41D_01> (ISO 13616 Mod-97)
ioc_finding[1] Browser  : Status=Live    | Origin=<ORIGIN_9F3AC41D_01> | TabId=42              | SWIFT <BIC_GB_9F3AC41D_01> (ISO 9362)
read_only_invariance    : zip_pre_sha256 == zip_post_sha256 (verified=true, 0 bytes extracted to disk)
seal_envelope           : starshield-evidence-seal/v1 | TIMESTAMPED_RFC3161 (imprint_binding_verified=true)
interchange_ready       : starshield export-case / export-timesketch propagates PARTIAL_INTERRUPTED_COLLECTION warning
```

---

## What It Solves (Pure Stdlib · Air-Gapped Ready)

1. **Velociraptor Offline Collection ZIP 4-Gate Reconciler (`ingest-velo-zip`)**: Streams `.zip` collections strictly in RAM (`0` disk extraction), decodes Windows `C%3A` / `%5C%5C.%5CC%3A`, `results/*%2F*.json`, and POSIX `%2Econfig` paths while blocking `..`/symlinks/AES/zip-bombs, and checks `collection_context.json`, `uploads.json` byte sizes, `All Matches Metadata == Uploads == uploads.json` (`SIGINT` silent-drop detection), and `Chrome.LocalStorage` closure before chaining container & IOC engines.
2. **Deep ISO 32000-1 PDF `/ObjStm` & CMap Diffing (`inspect-pdf`)**: Resolves `/Prev` XRef chains, hybrid `/XRefStm`, and PNG-predicted `/Type /XRef` streams to diff `Type-2 /ObjStm` objects across `%%EOF` saves—exempting genuine PAdES `/FT /Sig` visible `/AP` stamps while flagging content/XObject swaps, `/ToUnicode` CMap remapping, and `/Widths` anomalies (plus PNG/JPEG `inspect-image` and WebP/MP4/MOV `inspect-media` container observations).
3. **Chromium & Electron LevelDB `.log` + Snappy `.ldb` + `MANIFEST` Carving (`precheck`, `parse-leveldb-log`, `parse-leveldb-store`)**: Verifies 32 KiB WAL frames and Snappy SSTable blocks with Castagnoli `CRC32C` (`0x82F63B78`, mask `0xA282EAD8`) and replays `MANIFEST-*` across `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` states. *(Boundary: `precheck` flags 16-byte `SQLite format 3\x00` headers—such as newly created Chrome 156+ IndexedDB stores—for routing; StarShield does not parse SQLite.)*
4. **`RFC 3161` / `Ed25519` Sealing, `CASE`/`Timesketch` Export & 11-Tool `MCP` Airlock (`seal`, `verify-seal`, `export-case`, `export-timesketch`, `mcp`)**: Dual pre/post-read `SHA-256` (`O_RDONLY | O_NOFOLLOW`), offline DER `RFC 3161` `.tsq`/`.tsr` (`--tsa-url` sends only a 32-byte blind hash), check-digit verification (89-country IBAN, 250-territory SWIFT, Luhn, ABA, RF, LEI, TRC-20, EIP-55—syntax check only, never proof of fraud), and **11** read-only offline `stdio` MCP tools withholding prose by default.

---

## Quickstart

```bash
# Zero-install synthetic showcase (100% clean-room ISO/RFC test vectors, zero network calls):
uvx --from starshield-forensics starshield demo

# Install via PyPI (PEP 740 attested) or Homebrew Tap:
pip install starshield-forensics
# or: brew install Ziqi/tap/starshield-forensics

# Triage an offline Velociraptor ZIP, export CASE JSON-LD & Timesketch JSONL, or inspect a PDF / LevelDB store:
starshield ingest-velo-zip Collection.zip --output velo_report.json
starshield export-case velo_report.json --output velo_case.jsonld
starshield export-timesketch velo_report.json --output velo_timeline.jsonl
starshield inspect-pdf disputed_invoice.pdf
starshield parse-leveldb-store examples/corrupted_leveldb_challenge
```

### Offline Read-Only `MCP` Server (`11` Tools · Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "starshield-forensics": {
      "command": "uvx",
      "args": ["--from", "starshield-forensics==0.6.0", "starshield", "mcp"]
    }
  }
}
```
*(Optional local token vault: pass `"--vault-file", "/dev/shm/starshield_vault.json"` on Linux or `"/Users/<you>/.starshield/vault.json"` on macOS; restore locally via `starshield detokenize` and wipe via `starshield shred-vault`.)*

---

## Release Verification

Every release builds `starshield.pyz`, `.whl`, `.tar.gz`, and `starshield-forensics-0.6.0.spdx.json` bit-for-bit reproducibly on isolated GitHub runners, dual-verified against offline OpenSSH `Ed25519` [`KEYS.pub`](./KEYS.pub) + **SLSA Build Level 3** + **PyPI PEP 740**:

```bash
gh attestation verify starshield.pyz -R Ziqi/starshield-forensics
ssh-keygen -Y verify -f KEYS.pub -I "2196305+Ziqi@users.noreply.github.com" -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS
python3 scripts/build_reproducible.py --all-dists --dist-dir dist --verify
```

---

## Documentation, Validation & Governance

- **Architecture, Storage Boundaries & Full CLI/MCP Reference:** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · [`examples/README.md`](./examples/README.md) · [`CHANGELOG.md`](./CHANGELOG.md)
- **Clean-Room Provenance & 611-Vector Validation:** [`CLEANROOM_PROVENANCE.md`](./CLEANROOM_PROVENANCE.md) · [`VALIDATION_REPORT_FSR_ISO17025.md`](./VALIDATION_REPORT_FSR_ISO17025.md) · [`scripts/verify_cross_tool_forensics.py`](./scripts/verify_cross_tool_forensics.py) · [`benchmark/README.md`](./benchmark/README.md)
- **Upstream Ecosystem & Recognition:** Rapid7 Velociraptor [`Artifact Exchange #1375`](https://docs.velociraptor.app/exchange/artifacts/pages/generic.forensics.starshieldleveldb/), [`Velocidex/go-leveldb#1`](https://github.com/Velocidex/go-leveldb/pull/1) & [`Velocidex/velociraptor#5257`](https://github.com/Velocidex/velociraptor/pull/5257) · [`google/dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · Featured in *This Week in 4n6* (Week 48) & *Forensic Focus* · Zenodo Concept DOI [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804)
- **Security & Governance:** [`SECURITY.md`](./SECURITY.md) (48h private advisory SLA) · [`SECURITY_ASSURANCE_CASE.md`](./SECURITY_ASSURANCE_CASE.md) · [`SECURITY-INSIGHTS.yml`](./SECURITY-INSIGHTS.yml) · [`GOVERNANCE.md`](./GOVERNANCE.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · MIT License (`REUSE 3.3`) · Author: **Ziqi Xiao** (`@Ziqi`)
