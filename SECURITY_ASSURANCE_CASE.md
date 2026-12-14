# Security Assurance Case, Architecture & Scope Boundaries

> **Structured Software Assurance Case (structured per NIST IR 7608)** for `starshield-forensics` (`v0.5.0`).

---

## 1. High-Level Architecture (`documentation_architecture`)

`starshield-forensics` is an **offline-by-default, read-only command-line toolkit and library** written in pure Python >= 3.10 standard library with zero third-party runtime dependencies (invoking local `openssl`/`ssh-keygen` via `subprocess(..., shell=False)` only when explicitly requested by CLI `--tsa-ca-file`, `--ed25519-key`, or `--allowed-signers`):

```text
  Untrusted Local Artifact Copy (.log / .ldb / .json / .png / .jpg / .pdf / .webp / .mp4 / .tsr)
                                │
                                ▼
  ┌─────────────────────────────────────────────────────────────┐
  │ Trust Boundary 1: Bounded File & Size Gate (`cli.py` / `dir_fd`)│
  │  • Enforces `--max-mb` (default 64 MiB) & `O_NOFOLLOW`      │
  │  • Opens inputs strictly read-only; suppresses OS paths     │
  └─────────────────────────────┬───────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
  ┌───────────────┐     ┌───────────────┐     ┌─────────────────┐
  │ `leveldb_*`   │     │ `image/pdf/   │     │ `evidence_seal` │
  │ • 32KiB WAL   │     │  media`       │     │ & `ioc/export`  │
  │ • Snappy .ldb │     │ • PNG/JPEG/PDF│     │ • RFC3161/Ed25519│
  │ • MANIFEST    │     │ • WebP/MP4/MOV│     │ • CASE/Timesketch│
  └───────┬───────┘     └───────┬───────┘     └────────┬────────┘
          └─────────────────────┼──────────────────────┘
                                ▼
  ┌─────────────────────────────────────────────────────────────┐
  │ Trust Boundary 2: Keyed Pseudonymization & Output Gate      │
  │  • Default masked mode (`HMAC-SHA256` / `SHA-384` / BLAKE2b)│
  │  • Suppresses raw SHA-256, byte counts, UTC dates & text    │
  │  • Tags every claim: OBSERVED | DERIVED | INFERRED | UNKNOWN│
  └─────────────────────────────┬───────────────────────────────┘
                                ▼
      Deterministic JSON / JSON-LD / JSONL (`stdout` or `0600` `--output`)
```

---

## 2. Security Expectations & Operational Boundaries (`documentation_security`)

### What Users CAN Expect
- **Offline-by-Default & Blind-Hash-Only Opt-In TSA:** All default commands and all `10` MCP tools execute strictly offline inside network-disconnected forensic VMs with zero network sockets. Only when an operator explicitly passes CLI `starshield seal --tsa-url <https://...>` (enforcing HTTPS port 443, public-IP anti-SSRF validation blocking loopback/private/link-local/RFC 6598 ranges, and disabled HTTP redirects) does `evidence_seal.py` transmit **solely the 32-byte blind SHA-256 `messageImprint`**—zero bytes of evidence content ever leave the host.
- **Bounded Memory & Decompression Safety:** Input reads are capped by `--max-mb` (64 MiB default), compressed PNG `iCCP` and PDF `/FlateDecode` streams enforce a `16 MiB` (`16_777_216`) single-payload ceiling and a `32 MiB` (`33_554_432`) per-file cumulative decompression budget, and LevelDB `.ldb`/`.log` store parsing enforces Snappy expansion-ratio plausibility (`<= 24x + 64B`), upfront varint32 `declared_len` verification (`<= 16 MiB` per block without preallocation, `<= 64 MiB` cumulative Snappy decompression budget with proportional failure accounting), a `64 KiB` single-key cap, per-block `32x + 1 MiB` amplification bounds, a `250,000`-operation store ceiling (`active WAL -> active SSTable -> stale/orphan` priority), `128 MiB` cumulative materialized key/value + `256B`/op overhead accounting, and monotonic non-overlapping Index `BlockHandle` bounds (`O(file_size)` CRC32C).
- **Default Screen/Log Pseudonymization:** Without `--unredacted`, identifiers are keyed via CSPRNG `secrets.token_bytes(32)` HMAC (with configurable digest agility via `--hmac-digest` and external key separation via `--hmac-key-file`), and error paths scrub filenames and raw snippets from `stderr`.
- **Cryptographic Release Authenticity:** Official releases provide `SHA256SUMS` and detached OpenSSH `Ed25519` signatures (`SHA256SUMS.sig`) verifiable offline against `KEYS.pub`.

### What Users CANNOT Expect (Explicit Non-Guarantees)
- **Not Formal GDPR Anonymization:** Keyed HMAC pseudonymization prevents casual screen/log exposure; it is not formal legal anonymization against an adversary holding the original raw artifact.
- **Not Upstream Device Attestation:** File hashes verify post-acquisition byte integrity only; upstream device chain-of-custody requires independent acquisition logs.
- **Not an LLM Agent or Prompt-Injection Filter:** `starshield-forensics` performs deterministic binary/JSON parsing only; `starshield mcp` withholds free-form prose in default structural mode rather than attempting natural-language prompt filtering.

---

## 3. Threat Model & Trust Boundaries (`assurance_case`)

### Adversary Capabilities Assumed
Forensic inputs (Chromium caches, screenshots, exported chat JSONs) originate from **potentially adversarial or corrupted sources**. An attacker may craft inputs attempting to:
1. **T1 — Parser Resource Exhaustion / Decompression Bombs:** Oversized files, truncated LevelDB 32 KiB frames, malformed varints, PNG `iCCP` zlib bombs, or cyclic/truncated JPEG markers.
2. **T2 — Checksum Spoofing & False-Positive Injection:** Crafted account numbers, invalid country IBANs, or English words mimicking 8-letter SWIFT BICs to mislead investigators.
3. **T3 — Sensitive Data Leakage in Masked Mode:** Triggering parser exceptions (`UnicodeDecodeError`, `JSONDecodeError`, `OSError`) hoping raw filenames, paths, or plaintext chat snippets leak into `stderr`.
4. **T4 — Supply-Chain Tampering:** Modifying distributed `.pyz` or `.whl` artifacts or introducing vulnerable third-party transitive packages.

### Trust Boundaries
- **TB-1 (Disk $\rightarrow$ Parser):** Raw byte buffers read from untrusted files are treated as hostile until structurally validated (magic bytes, chunk bounds, CRC32 / CRC32C, UTF-8/UTF-16LE decoding bounds).
- **TB-2 (Internal Representation $\rightarrow$ CLI Output):** Unmasked fields exist only in transient process memory and are scrubbed prior to JSON serialization unless `--unredacted` is explicitly asserted by the operator.
- **TB-3 (Offline Maintainer Workstation $\rightarrow$ Public Distribution):** Release signing private keys reside exclusively in an encrypted local vault outside GitHub/Zenodo infrastructure.

---

## 4. Application of Saltzer & Schroeder Secure Design Principles (`implement_secure_design`)

1. **Economy of Mechanism:** Zero external runtime packages (`dependencies = []`), eliminating transitive PyPI supply-chain surface.
2. **Fail-Safe Defaults:** Masked HMAC pseudonymization is ON by default; `--max-mb=64` is enforced by default; malformed WAL frames increment `corrupted_frames_count` without crashing or executing dynamic code.
3. **Complete Mediation:** Every file read across CLI subcommands, MCP tools, and directory `precheck` passes through `read_bounded_bytes()` or pinned `dir_fd` streaming `_open_regular_nofollow_fd()` (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW`); every PNG chunk, WebP/MP4 box, PDF stream, ASN.1 DER element, and LevelDB physical record header checks remaining slice length before slicing or unpacking.
4. **Open Design:** Security relies on standard algorithms (`HMAC-SHA256/SHA384/BLAKE2b`, `Ed25519` release signatures) rather than obscurity; all source and test vectors are MIT-licensed.
5. **Separation of Privilege / Least Privilege:** Runs strictly as an unprivileged user process requiring read-only file access; release signing keys are air-gapped from CI runners.
6. **Least Common Mechanism:** Default Mode A CLI invocations run entirely in-memory with fresh per-run CSPRNG keys (`secrets.token_bytes(32)`) and zero background daemons. Only when `--vault-file` is explicitly passed for Mode B reversible detokenization is an OS `0600` (`O_NOFOLLOW`) local JSON lookup table persisted to the caller-specified path.

---

## 5. Countermeasures Against Common Implementation Weaknesses (CWE / OWASP)

| Weakness Class | CWE ID | Countermeasure & Verification Evidence |
| :--- | :--- | :--- |
| Arbitrary Code Execution / Deserialization | CWE-502 / CWE-94 | Never calls `eval`, `exec`, `pickle`, `marshal`, `yaml.load`, or `subprocess(..., shell=True)`. Verified via `Bandit` CI scan (`0` issues). |
| Uncontrolled Resource Consumption / Zip Bomb | CWE-400 / CWE-409 | `--max-mb` pre-read + streaming `read_bounded_bytes()` & `dir_fd` gates, `16 MiB` single-chunk / `32 MiB` cumulative `zlib` budgets, `24x + 64B` Snappy plausibility + upfront-reserved `16 MiB` single-block / `64 MiB` store Snappy decompression budgets, `64 KiB` InternalKey cap + per-block amplification bound + `250,000`-op & `128 MiB` store ceiling, `MAX_ASN1_DEPTH=32` / `MAX_ASN1_NODES=4096` / `MAX_TSR_BYTES=1 MiB` DER bounds, `MAX_BOX_DEPTH=16` / `MAX_BOX_COUNT=4096` / `MAX_MEDIA_CHUNKS=2048` media bounds, `MAX_SEAL_FILES=2000` / `512 MiB` seal & verify caps, and `4,096`-file `precheck` walk cap. |
| Out-of-Bounds Read / Truncated Frame Handling | CWE-125 | Explicit `offset + length > len(data)` allowlist checks across LevelDB 7-byte headers, PNG 12-byte chunk frames, and JPEG segment lengths. |
| Improper Input Validation | CWE-20 | Strict allowlists on `--schema` (`auto`, `chatsvc`, `generic-json`), `--hmac-digest` (`sha256`, `sha384`, `blake2b`), ISO-3166 alpha-2 (`250` codes), and ISO-13616 IBAN lengths (`89` countries). |
| Use of Broken Crypto / Hardcoded Keys | CWE-327 / CWE-798 | Uses CSPRNG `secrets.token_bytes(32)` + `HMAC-SHA256` (with `--hmac-digest` agility and `--hmac-key-file` external key storage); zero MD5/SHA-1. |
| Sensitive Information Exposure in Error Messages | CWE-209 | Exception handler in `cli.py` suppresses raw `UnicodeDecodeError`/`JSONDecodeError` context and scrubs input paths in masked mode (tested by canary unit tests). |

---

## 6. Verification Evidence Summary

1. **Automated Test Suite & Coverage (`>= 85%` Gate):** `tests/` + `benchmark/benchmark_suite.py` enforce **>= 85% statement coverage** across `starshield/` on Python 3.10–3.13 in `.github/workflows/ci.yml`.
2. **Static Security & Style Analysis:** `GitHub CodeQL`, `PyCQA Bandit`, and `Astral Ruff` execute automatically on every push/PR in CI with zero findings permitted.
3. **Bit-for-Bit Reproducible Builds:** `scripts/build_reproducible.py --verify` builds `starshield.pyz` twice from source and asserts identical `SHA-256` digests in CI, paired with `scripts/generate_spdx_sbom.py --verify` for ISO/IEC 5962:2021 SPDX 2.3 SBOM verification.
4. **Continuous Coverage-Guided & Mutation Fuzzing (`Fuzzing: 10/10`):** `tests/fuzz_parsers.py` + `.clusterfuzzlite/` (`google/clusterfuzzlite` + `Atheris` libFuzzer in `.github/workflows/cflite.yml`) continuously fuzz LevelDB 32 KiB WAL block reassembly, Snappy `.ldb` SSTable & `MANIFEST` decoding, PNG `iCCP` zlib streams, multi-segment JPEG `APP2`/`8BIM`, WebP/MP4/MOV & PDF containers, ASN.1/DER RFC 3161 responses, and ISO-7812/13616/9362 checksum validators, achieving `10/10` on the OpenSSF Scorecard `Fuzzing` check (`8.0/10` overall).
5. **Cross-Tool & Specification Test Harness (`611` Vectors):** `scripts/verify_cross_tool_forensics.py` verifies 611 deterministic vectors (`13` external differential vectors against Google `dfindexeddb` and `Pillow` when installed in an isolated QA venv via `--require-external`, plus `598` specification and check-digit/registry vectors).

---

## 7. Architectural Format Boundaries & Explicit Non-Goals (`documentation_roadmap`)

### Current Format & Evidentiary Boundaries (`v0.5.0`)
- **LevelDB `.log` + Snappy `.ldb` + `MANIFEST` Scope:** Parses 32 KiB `.log` `WriteBatch` frames, uncompressed (`0x00`) & Snappy-compressed (`0x01`) `.ldb` SSTable blocks (verifying 5-byte Castagnoli CRC32C trailers), and `MANIFEST-*` `VersionEdit` state transitions to reconcile `LIVE_ACTIVE`, `UI_SOFT_DELETED`, `LIVENESS_INDETERMINATE`, and `TOMBSTONED_HISTORICAL_RECOVERED` records; does **not** decompress Zstandard (`0x02`) SSTable blocks, reconstruct externalized `.blob` files, deserialize binary-only Blink V8 `StructuredClone` AST objects, or inspect SQLite B-Tree / `-wal` stores (such as newly created Chrome 156+ IndexedDB stores).
- **Evidence Chain Sealing & RFC 3161 Honesty Boundary:** `seal` / `verify-seal` verifies post-sealing byte integrity via dual pre/post-read `SHA-256` (`O_RDONLY | O_NOFOLLOW`), pure-stdlib ASN.1/DER `RFC 3161` `messageImprint`/nonce binding (`imprint_binding_verified`), and optional local OpenSSH `Ed25519` (`SSHSIG`); full X.509 CMS certificate-chain verification (`cms_signature_verified`) requires optional system `openssl ts -verify --tsa-ca-file`. Neither CLI sealing nor RFC 3161 timestamping proves authenticity prior to acquisition.
- **Container Structure Observation Only:** PNG, JPEG, PDF, WebP, and MP4/MOV container inspectors report deterministic structural markers (`CRC32`, `ICC_PROFILE`, structural trailer `%%EOF`, `VP8X`, `ftyp`/`mvhd`/`tkhd`, `/Info`, XMP) alongside benign explanations; they never claim pixel forgery or tamper authentication.

### Explicit Non-Goals (What the Project Intends NOT to Do)
- **No Cloud SaaS or Telemetry:** Will never upload evidence artifacts to remote servers or embed analytics.
- **No Built-In LLM Inference:** Will never bundle generative AI summarizers inside the evidentiary parser, preserving 100% deterministic reproducibility.
- **No Offensive / Bypass Capabilities:** Does not decrypt OS keychain secrets, bypass device passcodes, or modify source storage directories.
