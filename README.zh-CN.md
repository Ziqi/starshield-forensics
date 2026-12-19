# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/starshield-mark-dark.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/starshield-mark-light.svg"><img alt="StarShield" src="docs/assets/starshield-mark-light.svg" width="32" height="32" valign="middle"></picture> `starshield-forensics`（`v0.5.0` · 纯离线 LevelDB、证据链防篡改封存与容器结构初筛工具包）

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16602/badge)](https://www.bestpractices.dev/projects/16602)
[![OpenSSF Scorecard](https://img.shields.io/endpoint?url=https%3A%2F%2Fziqi.github.io%2Fstarshield%2Fscorecard.json)](https://github.com/Ziqi/starshield-forensics/actions/workflows/scorecard.yml)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://github.com/Ziqi/starshield-forensics/attestations)
[![PyPI](https://img.shields.io/pypi/v/starshield-forensics?label=PyPI%20%28PEP%20740%29&color=blue)](https://pypi.org/project/starshield-forensics/)
[![Featured in This Week in 4n6](https://img.shields.io/badge/Featured_in-This_Week_in_4n6_(Week_48)-0f766e)](https://thisweekin4n6.com/2026/11/29/week-48-2026/)
[![Forensic Focus Directory](https://img.shields.io/badge/Forensic_Focus-DFIR_Tool_Directory-1d4ed8)](https://www.forensicfocus.com/dfir-tool-directory/)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ziqi-starshield-forensics-7f069a09/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ziqi-starshield-forensics-7f069a09)

> **[English (`README.md`)](./README.md)** | **简体中文**

**面向数字取证与应急响应（DFIR）人员的默认纯离线、只读、零第三方运行依赖（Python >= 3.10 纯标准库）终端缓存、证据链封存与二进制容器初筛工具包（`<= v0.5.x` 各版本均为独立自研开源工程基线）：**
- **工程与分发：** PyPI [`starshield-forensics 0.5.0`](https://pypi.org/project/starshield-forensics/)（GitHub Actions 源码可重现构建 + 离线 `Ed25519` 双重校验 + PyPI PEP 740 发布证明）· Homebrew `brew install Ziqi/tap/starshield-forensics`（独立 `libexec` 公式）· 可重现 `starshield.pyz` / `wheel` / `sdist`（SLSA Build Level 3 [`/attestations`](https://github.com/Ziqi/starshield-forensics/attestations)）· Zenodo Concept DOI [`10.5281/zenodo.24145804`](https://doi.org/10.5281/zenodo.24145804)（当前解析至已归档的 `v0.3.7`）
- **行业周报与权威目录收录：** 获全球数字取证周报 [**《This Week in 4n6》（`Week 48 – 2026` 文章栏 + 软件发布栏双栏实名收录）**](https://thisweekin4n6.com/2026/11/29/week-48-2026/) · 入选英国 [**《Forensic Focus》官方工具目录**](https://www.forensicfocus.com/dfir-tool-directory/) · Google 官方库上游 `CRC32C` 漏洞验证报告 [`google/dfindexeddb#92`](https://github.com/google/dfindexeddb/issues/92) · [`FLOSS/fund`](https://dir.floss.fund/) 认证入池
- **在线文档门户：** [`https://ziqi.github.io/starshield/`](https://ziqi.github.io/starshield/)

---

## 核心定位与适用边界（`v0.5.0`）

1. **终端 LevelDB `.log` 预写日志、纯标准库 Snappy `.ldb` SSTable 与 `MANIFEST` 墓碑融合（`precheck`、`parse-leveldb-log` & `parse-leveldb-store`）**：只读检测本地 Chromium 浏览器（`Chrome / Edge / Brave` Local Storage、既有 LevelDB 型 IndexedDB、浏览器扩展 `Local Extension Settings`）及 `Microsoft Teams / Slack / WhatsApp Web` 本地缓存，支持 32 KiB `.log` 帧与纯标准库 Snappy（`0x01`）/ 未压缩（`0x00`）`.ldb` 数据块的 Castagnoli `CRC32C`（多项式 `0x82F63B78`，LevelDB 掩码加数 `0xA282EAD8`）逐块校验、坏块隔离、多记录 `MANIFEST-*` `VersionEdit` 状态机重放及 `0x00` 物理删除墓碑对比，精确区分 `LIVE_ACTIVE`（现存记录）、`UI_SOFT_DELETED`（应用层软删除）、`LIVENESS_INDETERMINATE`（由于活跃区截断或 `MANIFEST` 损坏导致存活态待定）与 `TOMBSTONED_HISTORICAL_RECOVERED`（已被墓碑或覆写取代但从底层块成功寻回的历史记录）。
2. **离线证据链防篡改封存、`RFC 3161` 可信时间戳与国际标准取证导出（`seal`、`verify-seal`、`export-case` & `export-timesketch`）**：采用读前/读后双 `SHA-256` 零改动校验（`O_RDONLY | O_NOFOLLOW`，拒接软链接与 FIFO），纯标准库构建与离线核验 `RFC 3161` ASN.1/DER `.tsq`/`.tsr`（默认 100% 离线，仅显式传入公网 HTTPS `--tsa-url` 时仅外发 32 字节盲哈希，零原件字节外传且内置反 SSRF 与禁用重定向守卫），支持本机 OpenSSH `Ed25519`（`SSHSIG`）签章及确定性 `CASE / UCO 1.3.0 JSON-LD` 与 `Google Timesketch JSONL` 导出。诚实双层核验声明：纯标准库核验 DER 结构、SHA-256 `messageImprint` 与 `nonce` 绑定（`imprint_binding_verified`）；完整 X.509 CMS 证书链验签（`cms_signature_verified`）需显式配合系统 `openssl ts -verify --tsa-ca-file`。
3. **PNG / JPEG / PDF / WebP / MP4 / MOV 容器结构观察（`inspect-image`、`inspect-pdf` & `inspect-media`）**：纯标准库解析 PNG `IHDR/IDAT/IEND` CRC32 与 `iCCP`（单块 `16 MiB` / 单文件累计 `32 MiB` 上限）、多段 JPEG `APP2 ICC_PROFILE` / `APP13 (8BIM)`、ISO 32000 PDF 增量保存修订历史（结构化 `%%EOF` / `xref` / `startxref`、`/FlateDecode` `/Type /ObjStm` 元数据与 `/JavaScript` `/Launch` 线索）、RFC 9649 `RIFF/WebP`（`VP8X`/`ICCP`/`EXIF`/`XMP `）及 ISO BMFF `MP4/MOV`（`ftyp`/`mvhd`/`tkhd` Mac 纪元 UTC 时间戳、`udta/meta/ilst` 与 Adobe XMP `uuid`），强制附带操作系统重存、平台转码、电子签章与表单填写等良性成因提示——**仅作容器结构观察，绝不构成图像篡改或文档伪造鉴定**。
4. **编码校验位语法核验与双模式脱敏（`starshield mcp` + `detokenize` + `shred-vault`）**：离线核验 `ISO/IEC 7812` 银行卡 `Luhn`、89 国 `ISO 13616 IBAN Mod-97`、250 地区 `ISO 9362 SWIFT/BIC`、美国 `ABA`、`ISO 11649 RF`、`ISO 17442 LEI`、`TRON TRC-20` Base58Check 及 `Ethereum EIP-55` 地址以排除 OCR 或抄录笔误。**校验位通过仅证明字符串符合数学编码格式，绝不代表存在欺诈，亦不证明任何交易实际发生。** `starshield mcp` 暴露 **10 项纯离线只读确定性工具**（新增 `starshield_verify_seal` 与 `starshield_inspect_media_container`，严禁暴露 `--tsa-url` 联网、私钥签名、`detokenize` 或 `shred-vault`）。

---

## 四级认知确定性分层与存储格式边界

每条输出均携带机器可读的认知等级（`OBSERVED` 物理观测 / `DERIVED` 确定性推算 / `INFERRED` 待外部印证线索 / `UNKNOWN` 本地证据边界外未知），并严格声明以下 `v0.5.0` 格式边界：

| 目标检材与应用 | 底层存储格式 | `v0.5.0` 支持状态与边界 |
| :--- | :--- | :--- |
| **`Chrome / Edge / Brave` Local Storage、既有 LevelDB IndexedDB、浏览器扩展 `Local Extension Settings`、`Teams / Slack / WhatsApp Web` JSON 与 KV 缓存** | LevelDB `.log` WAL + Snappy `.ldb` SSTable + `MANIFEST-*` | **原生支持（`.log` + Snappy `.ldb` + `MANIFEST`）**：通过 `precheck`、`parse-leveldb-log` 与 `parse-leveldb-store` 实现坏块隔离、孤儿表识别、UTF-8 / 奇偶偏移 UTF-16LE JSON 与 LocalStorage KV 文本提取及墓碑历史对账 |
| **证据链封存、时间戳与标准互操作导出** | `starshield-evidence-seal/v1` / DER `RFC 3161` / `CASE 1.3.0 JSON-LD` / `Timesketch JSONL` | **原生支持（`seal` / `verify-seal` / `export-case` / `export-timesketch`）**：默认 100% 离线，仅证明封存时刻之后的字节完整性，不代表采集前内容未被修改；完整 X.509 CMS 验签需传入 `--tsa-ca-file` 调用系统 `openssl` |
| **Zstandard (`0x02`) 压缩块、纯二进制 Blink V8 `StructuredClone` 与外部 `.blob` 目录** | Zstd 压缩块 / V8 二进制 AST (`0xFF`) / IndexedDB `.blob` | 诚实统计 `zstd_unsupported_blocks_count`、`blink_v8_non_json_values_skipped` 与 `external_blob_warning`；`v0.5.0` **不解压** `0x02` Zstd 块、**不重组**外部 `.blob` 大对象，亦**不反序列化**非 JSON 的纯二进制 V8 对象 |
| **`Chrome 156+` 新建站点 IndexedDB、`VS Code / Cursor state.vscdb`、原生加密 `WhatsApp Desktop messages.db`、`Discord SimpleCache`** | SQLite B-Tree / SQLCipher / `SimpleCache` | **不在 LevelDB 解析范围内**（`precheck` 支持 16 字节 `SQLite format 3\x00` 魔数无后缀文件分流识别；既有旧站点库仍留在 LevelDB，Chrome 156+ 新建库使用 SQLite，请使用 `sqlite3` 检查） |
| **本地会话代号金库与销毁（`--vault-file` / `shred-vault`）** | 同机 `0600` 明文映射 JSON | Python 标准库不含原生 AEAD，Linux 建议置于内存盘 `/dev/shm`，macOS 建议置于 `0700` 私有目录（如 `~/.starshield/vault.json`）；`shred-vault` 仅对验证通过的金库文件执行尽力而为双遍逻辑覆写与 `unlink`，在 SSD/NVMe 或 APFS/Btrfs/ZFS CoW 卷上不承诺底层闪存块不可恢复擦除 |

---

## 快速体验与 `MCP` 挂载

```bash
# 免克隆零安装体验内置 100% 净室合成样本（零网络外联）：
uvx --from starshield-forensics starshield demo

# 或通过官方 PyPI / macOS & Linux Homebrew Tap 安装：
pip install starshield-forensics
# 或：brew install Ziqi/tap/starshield-forensics
starshield demo

# 克隆源码实测内置 < 16 KB 损坏 LevelDB 靶场样本与全部测试套件（详见 examples/README.md）：
git clone https://github.com/Ziqi/starshield-forensics.git
cd starshield-forensics
python3 -m starshield precheck examples/corrupted_leveldb_challenge
python3 -m starshield parse-leveldb-store examples/corrupted_leveldb_challenge
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -W error tests/fuzz_parsers.py --stdlib --iterations 3000
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/benchmark_suite.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/verify_cross_tool_forensics.py
```

在 Claude Desktop / Cursor / Antigravity / Windsurf 中挂载 10 项纯离线只读确定性 `MCP` 工具（不传 `--vault-file` 时纯驻留内存；需跨会话还原时按平台配置）：

- **Linux（`tmpfs` 内存盘）：**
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

- **macOS（`0700` 私有用户目录，macOS 无 `/dev/shm`）：**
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

完整英文规格说明、双模式脱敏示例、损坏靶场指南（[`examples/README.md`](./examples/README.md)）、611 项向量验证脚本（[`scripts/verify_cross_tool_forensics.py`](./scripts/verify_cross_tool_forensics.py)，含 13 项外部工具差分对比 + 598 项规范与校验位核验）与签名验证步骤请参见 **[`README.md`](./README.md)**。
