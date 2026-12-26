<!-- SPDX-FileCopyrightText: 2026 Ziqi Xiao -->
<!-- SPDX-License-Identifier: MIT -->

# <picture><source media="(prefers-color-scheme: dark)" srcset="https://ziqi.github.io/starshield/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="https://ziqi.github.io/starshield/assets/starshield-mark-light.svg"><img alt="StarShield" src="https://ziqi.github.io/starshield/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics` (`v0.6.0`)

[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)

> **English** | **[简体中文](./README.zh-CN.md)** · **Portal:** <https://ziqi.github.io/starshield/> · **CLI & Boundaries:** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · **IndexedDB Spec (`v1.0`):** [`SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`](./docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md) ([DOI](https://doi.org/10.5281/zenodo.25553596))

Air-gapped, read-only (`"rb"` / `O_RDONLY | O_NOFOLLOW`) digital forensics engine and 11-tool `stdio` MCP server in pure `Python >= 3.10` standard library (`0` third-party dependencies).

## 1. Quickstart & Offline `MCP`

```bash
uvx --from starshield-forensics starshield demo   # zero-install synthetic showcase
pip install starshield-forensics                  # or: brew install Ziqi/tap/starshield-forensics

starshield --pseudonymize ingest-velo-zip Collection.zip --tsr-file seal.tsr --output report.json
starshield export-case report.json --output case.jsonld
starshield export-timesketch report.json --output timeline.jsonl
starshield inspect-pdf disputed_invoice.pdf
starshield parse-leveldb-store examples/corrupted_leveldb_challenge
```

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

## 2. Deterministic Capability Matrix

| Subsystem | Deterministic Byte Contract | CLI & Boundary |
| :--- | :--- | :--- |
| **Velociraptor ZIP 4-Gate** | Streams `.zip` in RAM (`0` disk writes), unquotes `%3A`/`%5C`/`%2E` paths, and verifies `collection_context.json`, `uploads.json` byte parity, `All Matches Metadata == Uploads` (`SIGINT` drop), and `Chrome.LocalStorage` closure. | `ingest-velo-zip` (`PARTIAL_INTERRUPTED_COLLECTION` on drops) |
| **Chromium/Electron LevelDB** | Checks 32 KiB `.log` frames and Snappy `.ldb` blocks via Castagnoli `CRC32C` (`0x82F63B78`, mask `0xA282EAD8`) and replays `MANIFEST-*` across `LIVE_ACTIVE` .. `TOMBSTONED_HISTORICAL_RECOVERED`. | `precheck`, `parse-leveldb-log`, `parse-leveldb-store` (routes non-LevelDB headers incl. Chrome 156+ IndexedDB) |
| **PDF `/ObjStm` & CMap Diff** | Traverses `/Prev`, `/XRefStm`, and PNG-predicted `/Type /XRef` streams to diff `Type-2 /ObjStm` revisions across `%%EOF` saves; exempts PAdES `/FT /Sig` `/AP` stamps while flagging `/ToUnicode` CMap & `/Widths` anomalies. | `inspect-pdf` (`ENCRYPTED_UNSUPPORTED` on `/Encrypt`) |
| **Media Container Screening** | Verifies PNG (`IHDR`/`IDAT`/`iCCP` CRC32), JPEG (`APP2` ICC + `APP13` `8BIM`), RFC 9649 `RIFF/WebP`, and ISO BMFF `MP4/MOV` (`ftyp`/`mvhd`/`tkhd` UTC timestamps & XMP boxes). | `inspect-image`, `inspect-media` (benign transcode caveats) |
| **`RFC 3161` / `Ed25519` Seal** | Dual pre/post-read `SHA-256`, offline DER `RFC 3161` `.tsq`/`.tsr`, OpenSSH `Ed25519`, `CASE 1.3.0` & `Timesketch` exports, check-digit math (IBAN, SWIFT, Luhn, ABA, RF, LEI, TRC-20, EIP-55), and 11 prose-withholding MCP tools. | `seal`, `verify-seal`, `export-case`, `export-timesketch`, `mcp` |

## 3. `StarShield-Bench-24` & Supply-Chain Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/benchmark_suite.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify_cross_tool_forensics.py
PYTHONDONTWRITEBYTECODE=1 python3 docs/specs/verify_indexeddb_spec_vectors.py

gh attestation verify starshield.pyz -R Ziqi/starshield-forensics
ssh-keygen -Y verify -f KEYS.pub -I "2196305+Ziqi@users.noreply.github.com" -n file -s SHA256SUMS.sig < SHA256SUMS
python3 scripts/build_reproducible.py --all-dists --dist-dir dist --verify
```

- **Validation & Upstream:** [`CLEANROOM_PROVENANCE.md`](./CLEANROOM_PROVENANCE.md) · [`VALIDATION_REPORT_FSR_ISO17025.md`](./VALIDATION_REPORT_FSR_ISO17025.md) · [`benchmark/README.md`](./benchmark/README.md) · [`examples/README.md`](./examples/README.md) · Velociraptor [`Exchange #1375`](https://docs.velociraptor.app/exchange/artifacts/pages/generic.forensics.starshieldleveldb/), [`go-leveldb#1`](https://github.com/Velocidex/go-leveldb/pull/1) & [`velociraptor#5257`](https://github.com/Velocidex/velociraptor/pull/5257) · [`dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · Zenodo [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804)
- **Governance:** [`SECURITY.md`](./SECURITY.md) · [`SECURITY_ASSURANCE_CASE.md`](./SECURITY_ASSURANCE_CASE.md) · [`SECURITY-INSIGHTS.yml`](./SECURITY-INSIGHTS.yml) · [`GOVERNANCE.md`](./GOVERNANCE.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`CHANGELOG.md`](./CHANGELOG.md) · MIT (`REUSE 3.3`) · **Ziqi Xiao** (`@Ziqi`)
