<!-- SPDX-FileCopyrightText: 2026 Ziqi Xiao -->
<!-- SPDX-License-Identifier: MIT -->

# Clean-Room Provenance & Specification Attestation (`CLEANROOM_PROVENANCE.md`)

`starshield-forensics` (`MIT` license, `REUSE 3.3` compliant) is developed strictly as a **100% pure-Python standard-library, zero-AI, clean-room implementation** derived exclusively from public technical specifications.

## 1. Public Specification Sources (`v0.6.0`)

| Module | Public Normative Reference | Clean-Room Guarantee |
| :--- | :--- | :--- |
| `starshield/velo_ingest.py` | PKWARE ZIP APPNOTE & Python stdlib `zipfile`, RFC 3986 Percent-Encoding, RFC 3161 (Internet X.509 PKI Time-Stamp Protocol), RFC 8785 (JSON Canonicalization) | Zero disk extraction (`zipfile.infolist()` in-memory streaming only); decodes cross-platform percent-encoded collection paths while blocking zip-slip, decoded `..`/control characters, POSIX symlinks, AES-encrypted archives, and decompression bombs; enforces 4-gate collection completeness reconciliation; zero code copied from any AGPLv3 or proprietary codebase. |
| `starshield/pdf_containers.py` & `starshield/_pdf_deep.py` | ISO 32000-1:2008 (PDF 1.7, §§7.3–7.5: lexical syntax, FlateDecode, §7.4.4.4 TIFF/PNG Row Predictors, XRef tables & Cross-Reference Streams, hybrid `/XRefStm`, Type-2 `/ObjStm` with `/First`/`/Extends`, `/Encrypt` standard security handlers, incremental updates, PAdES `/Type /Sig` & `/DSS`, and `/ToUnicode` CMap) | Zero third-party PDF or OCR/LLM libraries; deterministic revision diff grading (`SIGNATURE_ADDITION` / `METADATA_OR_ANNOT_ONLY` / `CONTENT_STREAM_OR_GLYPH_MUTATION`) and honest `ENCRYPTED_UNSUPPORTED` reporting; all test PDFs generated synthetically by unit tests. |
| `starshield/leveldb_log.py` & `starshield/leveldb_sstable.py` | Google LevelDB `log_format.md` / `table_format.md`, Snappy format spec, Chromium `idb_cmp1` public documentation | Zero third-party dependencies; 100% synthetic clean-room test vectors. |
| `starshield/evidence_seal.py`, `starshield/exporters.py` & `starshield/ioc_validators.py` | RFC 3161 TSP, CASE / UCO 1.3.0 JSON-LD, Google Timesketch JSONL, ISO/IEC 7812 Luhn, ISO 13616 IBAN Mod-97, ISO 9362 BIC, ISO 11649 RF, ISO 17442 LEI, TRON Base58Check, Ethereum EIP-55 | Pure Python `>= 3.10` standard library; zero proprietary modulus tables or third-party dependencies. |

## 2. License & Commercial Isolation Statement

- All source files in `starshield-forensics` are original works by Ziqi Xiao under the MIT License.
- No code, binary fixtures, or proprietary rules from any AGPLv3 repository or commercial/closed-source workspace are copied into or referenced by `starshield-forensics`.
- No real personal data, legal case files, or third-party confidential documents are stored in this repository; all test scenarios use synthetic placeholders (e.g., `Meridian Logistics Ltd`, `GBP 18,400.00`).
