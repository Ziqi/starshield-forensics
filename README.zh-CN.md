<!-- SPDX-FileCopyrightText: 2026 Ziqi Xiao -->
<!-- SPDX-License-Identifier: MIT -->

# <picture><source media="(prefers-color-scheme: dark)" srcset="https://ziqi.github.io/starshield/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="https://ziqi.github.io/starshield/assets/starshield-mark-light.svg"><img alt="StarShield" src="https://ziqi.github.io/starshield/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics` (`v0.6.0`)

[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)

> **[English](./README.md)** | **简体中文** · **文档门户：** <https://ziqi.github.io/starshield/> · **架构与命令手册：** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · **IndexedDB 格式规范 (`v1.0`)：** [`SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`](./docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md)（[DOI](https://doi.org/10.5281/zenodo.25553596)）

面向气隙环境的纯只读（`"rb"` / `O_RDONLY | O_NOFOLLOW`）数字取证引擎与 `11` 工具 `stdio` MCP 服务端——`Python >= 3.10` 纯标准库实现，`0` 第三方依赖。

## 1. 快速上手与离线 `MCP`

```bash
uvx --from starshield-forensics starshield demo   # 免安装运行内置净室合成向量
pip install starshield-forensics                  # 或: brew install Ziqi/tap/starshield-forensics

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

## 2. 核心确定性能力矩阵

| 核心子系统 | 确定性字节核验契约 | 命令与边界 |
| :--- | :--- | :--- |
| **Velociraptor 采集包四门对账** | 纯内存流式解析 `.zip`（`0` 磁盘解压），解码 `%3A`/`%5C`/`%2E` 路径，核验 `collection_context.json`、`uploads.json` 字节守恒、`All Matches Metadata == Uploads`（`SIGINT` 丢包）与 `Chrome.LocalStorage` 闭包。 | `ingest-velo-zip`（残卷降级为 `PARTIAL_INTERRUPTED_COLLECTION`） |
| **Chromium/Electron LevelDB 恢复** | 按 Castagnoli `CRC32C`（`0x82F63B78`，掩码 `0xA282EAD8`）校验 32 KiB `.log` 帧与 Snappy `.ldb` 块，重放 `MANIFEST-*` 对账 `LIVE_ACTIVE` 至 `TOMBSTONED_HISTORICAL_RECOVERED` 四态记录。 | `precheck`, `parse-leveldb-log`, `parse-leveldb-store`（分流非 LevelDB 头，含 Chrome 156+ 新建 IndexedDB） |
| **PDF `/ObjStm` 与 CMap 差分** | 追踪 `/Prev`、混合 `/XRefStm` 与 PNG 行预测 `/Type /XRef` 流，逐版对比 `Type-2 /ObjStm` 对象变更；豁免合法 PAdES `/FT /Sig` `/AP` 签章，检出 `/ToUnicode` CMap 重映射与 `/Widths` 字宽异常。 | `inspect-pdf`（遇 `/Encrypt` 返回 `ENCRYPTED_UNSUPPORTED`） |
| **图像与音视频容器筛查** | 校验 PNG（`IHDR`/`IDAT`/`iCCP` CRC32）、JPEG（`APP2` ICC + `APP13` `8BIM`）、RFC 9649 `RIFF/WebP` 及 ISO BMFF `MP4/MOV`（`ftyp`/`mvhd`/`tkhd` UTC 时间戳与 XMP 盒）。 | `inspect-image`, `inspect-media`（附系统重存与转码良性提示） |
| **`RFC 3161` / `Ed25519` 封签导出** | 读前/读后双 `SHA-256`、离线 DER `RFC 3161` `.tsq`/`.tsr`、OpenSSH `Ed25519`、`CASE/UCO 1.3.0` 与 `Timesketch` 导出、校验位验算（IBAN、SWIFT、Luhn、ABA、RF、LEI、TRC-20、EIP-55）及 11 项只读 MCP 工具。 | `seal`, `verify-seal`, `export-case`, `export-timesketch`, `mcp` |

## 3. `StarShield-Bench-24` 一键复现与供应链验真

```bash
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/benchmark_suite.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify_cross_tool_forensics.py
PYTHONDONTWRITEBYTECODE=1 python3 docs/specs/verify_indexeddb_spec_vectors.py

gh attestation verify starshield.pyz -R Ziqi/starshield-forensics
ssh-keygen -Y verify -f KEYS.pub -I "2196305+Ziqi@users.noreply.github.com" -n file -s SHA256SUMS.sig < SHA256SUMS
python3 scripts/build_reproducible.py --all-dists --dist-dir dist --verify
```

- **验证与上游生态：** [`CLEANROOM_PROVENANCE.md`](./CLEANROOM_PROVENANCE.md) · [`VALIDATION_REPORT_FSR_ISO17025.md`](./VALIDATION_REPORT_FSR_ISO17025.md) · [`benchmark/README.md`](./benchmark/README.md) · [`examples/README.md`](./examples/README.md) · Velociraptor [`Exchange #1375`](https://docs.velociraptor.app/exchange/artifacts/pages/generic.forensics.starshieldleveldb/)、[`go-leveldb#1`](https://github.com/Velocidex/go-leveldb/pull/1) 与 [`velociraptor#5257`](https://github.com/Velocidex/velociraptor/pull/5257) · [`dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · Zenodo [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804)
- **安全与治理：** [`SECURITY.md`](./SECURITY.md) · [`SECURITY_ASSURANCE_CASE.md`](./SECURITY_ASSURANCE_CASE.md) · [`SECURITY-INSIGHTS.yml`](./SECURITY-INSIGHTS.yml) · [`GOVERNANCE.md`](./GOVERNANCE.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`CHANGELOG.md`](./CHANGELOG.md) · MIT（`REUSE 3.3`）· **Ziqi Xiao**（`@Ziqi`）
