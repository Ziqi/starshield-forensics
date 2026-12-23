# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/starshield-mark-light.svg"><img alt="StarShield" src="docs/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics` (`v0.6.0`)

[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)

> **[English (`README.md`)](./README.md)** | **简体中文** · **文档门户：** <https://ziqi.github.io/starshield/> · **完整架构与命令手册：** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · **IndexedDB 二进制取证格式规范 (`v1.0`)：** [`docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`](./docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md)（[DOI: `10.5281/zenodo.25553596`](https://doi.org/10.5281/zenodo.25553596)）

**纯内存零落盘拦截 Velociraptor 离线采集 `SIGINT` 静默残卷、穿透拆解 PDF `/ObjStm` 增量篡改并寻回 Chromium/Electron LevelDB 物理墓碑记录——Python `>= 3.10` 纯标准库零第三方依赖，内置 `RFC 3161` / `Ed25519` 防篡改证据封存。**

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

## 四大核心能力（纯标准库 · 气隙环境开箱即用）

1. **Velociraptor 离线采集包四重防残卷核销与流式串联（`ingest-velo-zip`）**：全程纯内存流式解析（`0` 磁盘解压），跨平台兼容解码 Windows `C%3A` / `%5C%5C.%5CC%3A`、`results/*%2F*.json` 与 Linux/macOS `%2Econfig` 路径并严防 `..`/软链接/AES/压缩炸弹；强制执行四重账实核销（`collection_context.json` 状态、`uploads.json` 逐文件字节守恒、`All Matches Metadata == Uploads == uploads.json` 秒抓 `SIGINT` 在途丢包、以及 `Chrome.LocalStorage` 目录闭包），检出残卷时在封存信封与 `CASE / Timesketch` 导出中诚实降级标注 `PARTIAL_INTERRUPTED_COLLECTION`。
2. **ISO 32000-1 PDF `/ObjStm` 对象流与 `/ToUnicode` 字形映射深审（`inspect-pdf`）**：追踪 `/Prev` 交叉引用链、混合 `/XRefStm` 与 PNG 行预测器压缩 `/Type /XRef` 流，逐版本对比 `Type-2 /ObjStm` 内部对象变更——精准豁免合法 PAdES `/FT /Sig` 可视签章（`/AP`），直抓内容流/图像替换、`/ToUnicode` 数字映射篡改与 `/Widths` 字宽越界（同步提供 PNG/JPEG `inspect-image` 与 WebP/MP4/MOV `inspect-media` 容器结构观察及良性成因提示）。
3. **Chromium & Electron LevelDB `.log` + Snappy `.ldb` + `MANIFEST` 四态恢复（`precheck`、`parse-leveldb-log`、`parse-leveldb-store`）**：逐块执行 Castagnoli `CRC32C`（`0x82F63B78`，掩码 `0xA282EAD8`）校验与 `MANIFEST-*` `VersionEdit` 状态机重放，精确对账 `LIVE_ACTIVE`、`UI_SOFT_DELETED`、`LIVENESS_INDETERMINATE` 与 `TOMBSTONED_HISTORICAL_RECOVERED` 记录。（*格式边界：`precheck` 识别 16 字节 `SQLite format 3\x00` 文件头——如 Chrome 156+ 新建站点 IndexedDB——以分流提示，本工具不解析 SQLite 数据库。*）
4. **`RFC 3161` / `Ed25519` 证据链封存、标准导出与 `11` 工具只读 `MCP` 气闸（`seal`、`verify-seal`、`export-case`、`export-timesketch`、`mcp`）**：读前/读后双 `SHA-256` 零改动校验（`O_RDONLY | O_NOFOLLOW`）、纯标准库 DER `RFC 3161` 时间戳核验、89 国 IBAN / 250 地区 SWIFT / Luhn / ABA / RF / LEI / TRC-20 / EIP-55 数学语法校验（仅核验编码格式，不构成欺诈认定），以及 **11 项**默认隐去自由文本的纯离线只读 `stdio` MCP 工具。

---

## 快速上手与 `MCP` 挂载

```bash
# 免安装体验内置 100% 净室合成测试向量（零网络请求）：
uvx --from starshield-forensics starshield demo

# 通过官方 PyPI（PEP 740 数字证明）或 Homebrew 安装：
pip install starshield-forensics
# 或：brew install Ziqi/tap/starshield-forensics

# 离线核销 Velociraptor 采集 ZIP 并导出 CASE JSON-LD 与 Timesketch 时间线：
starshield ingest-velo-zip Collection.zip --output velo_report.json
starshield export-case velo_report.json --output velo_case.jsonld
starshield export-timesketch velo_report.json --output velo_timeline.jsonl
```

在 Claude Desktop / Cursor / Antigravity / Windsurf 中挂载 `11` 项纯离线只读 `MCP` 工具：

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

---

## 可重现构建验签、上游生态与合规治理

```bash
gh attestation verify starshield.pyz -R Ziqi/starshield-forensics
ssh-keygen -Y verify -f KEYS.pub -I "2196305+Ziqi@users.noreply.github.com" -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS
```

- **架构细表、存储边界与完整命令参考：** [`docs/ARCHITECTURE_AND_CLI_REFERENCE.md`](./docs/ARCHITECTURE_AND_CLI_REFERENCE.md) · [`examples/README.md`](./examples/README.md) · [`CHANGELOG.md`](./CHANGELOG.md)
- **净室溯源与 611 组向量验证：** [`CLEANROOM_PROVENANCE.md`](./CLEANROOM_PROVENANCE.md) · [`VALIDATION_REPORT_FSR_ISO17025.md`](./VALIDATION_REPORT_FSR_ISO17025.md) · [`scripts/verify_cross_tool_forensics.py`](./scripts/verify_cross_tool_forensics.py) · [`benchmark/README.md`](./benchmark/README.md)
- **上游合入与行业收录：** Rapid7 Velociraptor [`Artifact Exchange #1375`](https://docs.velociraptor.app/exchange/artifacts/pages/generic.forensics.starshieldleveldb/)、[`Velocidex/go-leveldb#1`](https://github.com/Velocidex/go-leveldb/pull/1) 与主仓 [`Velocidex/velociraptor#5257`](https://github.com/Velocidex/velociraptor/pull/5257) · [`google/dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · 《This Week in 4n6》（Week 48 双栏）与《Forensic Focus》目录 · Zenodo Concept DOI [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804)
- **安全治理：** [`SECURITY.md`](./SECURITY.md) · [`SECURITY_ASSURANCE_CASE.md`](./SECURITY_ASSURANCE_CASE.md) · [`SECURITY-INSIGHTS.yml`](./SECURITY-INSIGHTS.yml) · [`GOVERNANCE.md`](./GOVERNANCE.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · MIT（`REUSE 3.3`）· 作者：**Ziqi Xiao**（`@Ziqi`）
