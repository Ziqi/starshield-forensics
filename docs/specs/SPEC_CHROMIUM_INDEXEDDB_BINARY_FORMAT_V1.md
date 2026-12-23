# Chromium IndexedDB LevelDB & Blink Binary Forensic Format Specification

- **Specification Version**: `1.0`
- **Publication Date**: `2026-12-23`
- **DOI**: [`10.5281/zenodo.25553596`](https://doi.org/10.5281/zenodo.25553596)
- **Author**: Ziqi Xiao (`@Ziqi` · <https://github.com/Ziqi> · `ORCID: 0009-0009-8338-0363`)
- **Repository**: <https://github.com/Ziqi/starshield-forensics> (`docs/specs/SPEC_CHROMIUM_INDEXEDDB_BINARY_FORMAT_V1.md`)
- **License**: Creative Commons Attribution 4.0 International (`CC-BY-4.0`) / `MIT` (companion Python verifier)
- **Status**: Open Technical Format Specification (Clean-Room Reference & Synthetic Test Vectors)

---

## Abstract

This specification defines the on-disk binary storage format used by Chromium-based web browsers (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi, and Electron/CEF runtimes) to persist W3C Indexed Database API (`IndexedDB`) state inside a LevelDB key-value store paired with an external binary sidecar directory. It provides normative byte-level contracts for the covered LevelDB-backed subset:

1. Storage directory layouts and multi-endian primitive encodings (including WTF-16 code-unit preservation);
2. Ternary `KeyPrefix` bit-packing and the `idb_cmp1` custom comparator ordering rules (including five deterministic bytewise-order inversions);
3. Global, Database, ObjectStore, and Index metadata key-value schemas (including packed 64-bit `DataVersion`);
4. `IDBKey` binary tags and asymmetric `ObjectStoreData` / `ExistsEntry` / `IndexData` record envelopes;
5. Blink `IDBValueWrapper` compression/wrapping headers and V8 `SerializedScriptValue` wire tags (including cyclic object reference tables, postfix `ArrayBufferView` dual-reference binding, and `WebCrypto` `CryptoKey` structures);
6. External `Blob` / `File` metadata streams, deletion journals (`kAllBlobsNumber = 1`), and hexadecimal sidecar path resolution; and
7. Physical LevelDB write-ahead log (`.log`) 7-byte single and multi-fragment frames, Snappy-compressed sorted string tables (`.ldb`), 56-bit sequence liveness reconciliation, and four independent self-contained reproducible hexadecimal test vectors (`TV-01` through `TV-04`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` in this document are to be interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope, Storage Directory Layout & Byte-Order Conventions

### 1.1 Scope

This document specifies the LevelDB-backed Chromium IndexedDB storage format (Global Metadata `SchemaVersion` `3` through `5`, Blink `SerializedScriptValue` wire versions up to `21`, and V8 `ValueSerializer` wire versions up to `16`). Non-LevelDB storage backends (including Chromium's newer alternative relational backing store introduced for newly created origins in Chrome 156+) are out of scope; applicability of this specification is determined by the presence of `*.indexeddb.leveldb/CURRENT` or `indexeddb.leveldb/CURRENT`. All structural definitions are derived from public Chromium `BSD-3-Clause` format contracts and verified against self-contained synthetic test vectors.

### 1.2 On-Disk Storage Directory Layout

Chromium partitions LevelDB-backed IndexedDB persistence across two sibling directories per storage bucket: a `.leveldb` directory holding keys, metadata, and inline serialized values, and an optional `.blob` directory holding externalized `Blob`, `File`, and wrapped large-value payloads.

| Storage Context | Relative Path Under Browser Profile Root | Contents |
| :--- | :--- | :--- |
| First-Party Default Bucket (LevelDB) | `IndexedDB/<origin_id>.indexeddb.leveldb/` | `CURRENT`, `MANIFEST-*`, `*.log` (WAL), `*.ldb` (SSTables) |
| First-Party Default Bucket (Sidecar) | `IndexedDB/<origin_id>.indexeddb.blob/` | Sharded hexadecimal external `Blob` / `File` payloads |
| Partitioned / Non-Default Storage Bucket (LevelDB) | `WebStorage/<bucket_id>/IndexedDB/indexeddb.leveldb/` | Bucket-scoped LevelDB instance |
| Partitioned / Non-Default Storage Bucket (Sidecar) | `WebStorage/<bucket_id>/IndexedDB/indexeddb.blob/` | Bucket-scoped external `Blob` / `File` payloads |

For first-party default buckets, `<origin_id>` serializes the origin tuple `(scheme, host, port)` by replacing scheme/host separators with underscores and appending `_0` when the default scheme port is used (for example, `https://portal.meridian-logistics.example` maps to `https_portal.meridian-logistics.example_0`). For partitioned or non-default storage buckets (`WebStorage/<bucket_id>/IndexedDB/`), the numeric `<bucket_id>` maps back to its owning origin and storage key via the browser profile's external `QuotaManager` bucket catalog (while each database's serialized origin is also redundantly recorded inside Database Metadata `ORIGIN_NAME`, `§3.2`).

### 1.3 Multi-Endian Primitive Encodings & WTF-16 Conventions

Chromium IndexedDB combines multiple distinct integer, string, and floating-point byte-ordering conventions within a single key-value record. A conformant forensic parser `MUST` apply field-specific endianness rules rather than assuming uniform little-endian layout:

| Primitive Name | Endianness | Framing / Width | Normative Binary Encoding Contract |
| :--- | :--- | :--- | :--- |
| `Byte` | N/A | Fixed `1` byte | Unsigned 8-bit integer (`0x00`..`0xFF`). |
| `Bool` | N/A | Fixed `1` byte | `0x00` = `false`; any non-zero byte (`0x01` canonical) = `true`. |
| `Int` (`EncodeInt`) | **Little-Endian** | Implicit slice (`1..8` bytes) | Non-negative `int64` (`0 <= n <= 2^63 - 1`) with trailing zero most-significant bytes stripped, emitting **at least 1 byte**: `0` encodes as `0x00`; `260` (`0x0104`) encodes as `04 01`. Has **no** inline length prefix; callers `MUST` bound decoding by an enclosing bitfield width or value slice end. |
| `VarInt` (`EncodeVarInt`) | **Little-Endian Base-128** | Self-delimiting (`1..9` bytes; `<= 10`B decoder ceiling) | Unsigned LEB128 over non-negative `int64` (`0 <= n <= 2^63 - 1`, enforced by Chromium `DCHECK_GE(from, 0)`): 7 payload bits per byte (`b & 0x7F`); bit 7 (`0x80`) is `1` on continuation bytes and `0` on the terminal byte (`0` -> `00`, `1` -> `01`, `260` -> `84 02`, `270` -> `8e 02`). Decoders `MUST` reject sequences exceeding 10 bytes or overflowing signed 64-bit bounds. |
| `Sint32` (V8 ZigZag) | **Little-Endian Base-128** | Self-delimiting (`1..5` bytes) | Signed 32-bit integer mapped via `zz = ((n << 1) ^ (n >> 31)) & 0xFFFFFFFF` and encoded as `VarInt` (`0 -> 0`, `-1 -> 1`, `1 -> 2`, `-2 -> 3`). Decoders `MUST` reject decoded unsigned `zz > 0xFFFFFFFF`. |
| `String` (`EncodeString`) | **Big-Endian (`WTF-16BE`)** | Implicit slice (`2 * N` bytes) | Sequence of `N` arbitrary 16-bit unsigned code units (**WTF-16**), each serialized high byte first (`(u >> 8), (u & 0xFF)`). ASCII `'A'` (`U+0041`) encodes as `00 41`. Web applications (e.g., `lz-string` UTF-16 compression) routinely persist **unpaired surrogates (`0xD800..0xDFFF`)**; parsers `MUST` preserve or losslessly escape lone surrogates without throwing UTF-8 decoding errors. |
| `StringWithLength` | `VarInt` + **`WTF-16BE`** | `VarInt(N)` + `2 * N` bytes | `VarInt` count of **16-bit code units** (`byte_length / 2`, **not** byte length), followed immediately by `2 * N` `WTF-16BE` bytes. |
| `Utf16LeString` (V8 `'c'`) | **Little-Endian (`WTF-16LE`)** | `VarInt(2 * N)` + `2 * N` bytes | Used exclusively inside V8 `ValueSerializer` two-byte strings (`tag 0x63`), prefixed by **byte** length (`2 * N`) and encoded low byte first; `MAY` likewise contain unpaired `0xD800..0xDFFF` code units. |
| `Binary` (`EncodeBinary`) | Raw byte sequence | `VarInt(M)` + `M` bytes | `VarInt` byte length `M` followed by `M` raw octets. |
| `Double` (`EncodeDouble`) | **Host Endian** (`LE` on x86/ARM) | Fixed `8` bytes | IEEE-754 `binary64` floating-point value (`struct "<d"` on x86, x86_64, and ARM64 endpoints). Negative zero (`-0.0`, IEEE-754 bit pattern `0x8000000000000000`, stored on little-endian disk as `00 00 00 00 00 00 00 80`) `MUST` be canonicalized to positive zero (`+0.0`, `00 00 00 00 00 00 00 00`) for `IDBKey` equality. |
| `Uint64BE` / `Uint32BE` | **Big-Endian (Network)** | Fixed `8` / `4` bytes | Used exclusively in the Blink v21+ `kTrailerOffsetTag` (`0xFE`) header and `kTrailerRequiresInterfacesTag` (`0xA0`) count field. |

---

## 2. `KeyPrefix` Framing & Custom Comparator `idb_cmp1` Ordering Rules

### 2.1 Ternary `KeyPrefix` Bit-Length Header

Every LevelDB user key in an IndexedDB store begins with an encoded 3-tuple `KeyPrefix(database_id, object_store_id, index_id)`. Byte `0` packs the stripped little-endian byte lengths `(L_db, L_os, L_idx)` of the three non-negative integer identifiers:

```text
  Bit:    7   6   5 | 4   3   2 | 1   0
        +-----------+-----------+-------+
        | L_db - 1  | L_os - 1  |L_idx-1|
        +-----------+-----------+-------+
          (1..8 B)    (1..8 B)   (1..4 B)
```

Formally:

- `L_db = ((header >> 5) & 0x07) + 1` (range `1..8` bytes; `database_id` occupies bytes `[1 .. L_db]` as stripped little-endian `Int`);
- `L_os = ((header >> 2) & 0x07) + 1` (range `1..8` bytes; `object_store_id` occupies bytes `[1 + L_db .. L_db + L_os]` as stripped little-endian `Int`);
- `L_idx = (header & 0x03) + 1` (range `1..4` bytes; `index_id` occupies bytes `[1 + L_db + L_os .. L_db + L_os + L_idx]` as stripped little-endian `Int`).

Total `KeyPrefix` length is `1 + L_db + L_os + L_idx` bytes (minimum `4` bytes, maximum `21` bytes). In the common case where all three IDs lie in `0..255`, `header == 0x00` and the prefix is `4` bytes `[0x00, db_id, os_id, idx_id]`.

### 2.2 Keyspace Partition Routing Table

| `database_id` | `object_store_id` | `index_id` | Canonical `KeyPrefix` Example | Partition Class |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `0` | `0` | `00 00 00 00` | **Global Metadata** (`§3.1`) |
| `>= 1` | `0` | `0` | `00 <db> 00 00` | **Database / ObjectStore / Index Metadata** (`§3.2–§3.4`) |
| `>= 1` | `>= 1` | `1` | `00 <db> <os> 01` | **`ObjectStoreData`** primary record table (`§4.2`) |
| `>= 1` | `>= 1` | `2` | `00 <db> <os> 02` | **`ExistsEntry`** live version table (`§4.3`) |
| `>= 1` | `>= 1` | `3` | `00 <db> <os> 03` | **`BlobEntry`** external object sidecar table (`§6.1`) |
| `>= 1` | `>= 1` | `>= 30` | `00 <db> <os> <idx>` | **`IndexData`** secondary index table (`§4.4`, `kMinimumIndexId = 30`) |

### 2.3 Five Deterministic Ordering Inversions Between `idb_cmp1` and `memcmp`

Chromium registers a custom LevelDB comparator named `idb_cmp1` (recorded in LevelDB `MANIFEST` `Comparator` version edit records). Unlike default LevelDB `leveldb.BytewiseComparator` (`memcmp`), `idb_cmp1` decodes structural fields and compares them semantically. At least **five deterministic byte-order inversions** occur between `memcmp` and `idb_cmp1`:

1. **Multi-Byte Little-Endian `KeyPrefix` ID Inversion**: Within the same byte width (`L_db = 2`, `header = 0x20`), `database_id = 512` encodes as `20 00 02 ...` while `database_id = 257` encodes as `20 01 01 ...`. At byte `1`, `memcmp` evaluates `0x00 < 0x01` (`512 < 257`), whereas `idb_cmp1` evaluates `512 > 257`.
2. **`IDBKey` Type-Tag vs W3C Logical Rank Inversion**: On disk, `IDBKey` type tags are assigned `1 = String`, `2 = Date`, `3 = Number`, `4 = Array`, `6 = Binary`. However, W3C IndexedDB logical key ordering (`idb_cmp1`) mandates:
   $$\text{Number (tag } 3) < \text{Date (tag } 2) < \text{String (tag } 1) < \text{Binary (tag } 6) < \text{Array (tag } 4)$$
   Consequently, `String("INV")` (`tag 0x01`) sorts **before** `Number(18400.0)` (`tag 0x03`) under `memcmp`, but **after** `Number(18400.0)` under `idb_cmp1`.
3. **Length-Prefixed `StringWithLength`, WTF-16 Code-Unit & Little-Endian `float64` Inversions**: `StringWithLength` prepends `VarInt(code_unit_len)`. Under `memcmp`, `"z"` (`01 00 7a`) sorts before `"bb"` (`02 00 62 00 62`) because length byte `0x01 < 0x02`, whereas `idb_cmp1` compares 16-bit code units (`"bb" < "z"`). Furthermore, `idb_cmp1` `MUST` compare raw `2 * N` `WTF-16BE` octets directly as unsigned 16-bit integers **before** any UTF-8 conversion: replacing a lone surrogate `0xD800` with `U+FFFD` (`0xFFFD`) prior to comparison falsely orders it *after* `0xE000..0xFFFC`. Similarly, little-endian IEEE-754 `float64` keys store least-significant mantissa octets first (scrambling `memcmp` byte order across both positive and negative numbers, with negative numbers additionally inverting sign-magnitude direction), so `memcmp` cannot substitute for `idb_cmp1` on any `Number` or `Date` key.
4. **Multi-Byte LEB128 `VarInt` Continuation-Bit Inversion (Metadata Keys)**: Inside `ObjectStoreMetaDataKey` (`0x32`), `IndexMetaDataKey` (`0x64`), and retired-ID metadata keys, identifiers are serialized via 7-bit LEB128 `VarInt`. Because low-order 7 bits appear first with bit 7 set (`0x80`), `object_store_id = 256` encodes as `80 02` while `object_store_id = 129` encodes as `81 01`. Under `memcmp`, `0x80 < 0x81` orders `256 < 129`, whereas `idb_cmp1` decodes `VarInt` values numerically (`129 < 256`).
5. **`IndexDataKey` Wire-Order vs Comparator-Order Field Inversion**: On disk, `IndexDataKey` (`§4.4`) serializes its suffix in the physical order `index_key || sequence_number (VarInt) || primary_key`, **whereas** Chromium's `CompareSuffix<IndexDataKey>` decodes `sequence_number` first from the slice but evaluates **`index_key` -> `primary_key` -> `sequence_number`** (`primary_key` takes precedence over `sequence_number`). For identical `index_key`, `(seq=1, pk="B")` (`... 01 <"B">`) precedes `(seq=2, pk="A")` (`... 02 <"A">`) under `memcmp`, but sorts **after** `(seq=2, pk="A")` under `idb_cmp1`.

### 2.4 Normative Rule & Defensive Bounds for Forensic Scanners

A generic LevelDB reader configured with `BytewiseComparator` that performs binary search (`Seek()` / `Get()`) over SSTable index blocks or restart arrays **will follow invalid binary-search branches and silently miss existing keys** whenever an inversion boundary is crossed.

To guarantee zero missed records without `idb_cmp1` seek traps, an offline forensic engine `MUST` either:

1. Implement full `idb_cmp1` structural comparison (including raw WTF-16BE slice comparison, asymmetric prefix-only `IndexDataKey` cursor bounds, and `primary_key`-before-`sequence_number` ordering); **or**
2. Perform a **linear sequential scan** of all physical `.ldb` Data Blocks and `.log` WAL `WriteBatch` frames, grouping records by canonical encoded user key (normalizing `-0.0` to `+0.0` inside `Number`/`Date` `IDBKey` payloads) and resolving live vs historical state strictly via the 56-bit LevelDB `InternalKey` sequence number (`§7.3`).

When decoding untrusted disk images, parsers `SHOULD` enforce a maximum recursive `IDBKey` array nesting depth (for example, `<= 64` levels) to prevent stack exhaustion on crafted inputs.

---

## 3. Global, Database, ObjectStore & Index Metadata Layouts

### 3.1 Global Metadata Keys (`KeyPrefix = 00 00 00 00`)

Global metadata keys follow `00 00 00 00 <type_byte> [suffix]`:

| `type_byte` | Symbolic Name | Key Suffix After `type_byte` | Value Encoding | Forensic Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` (`0`) | `SchemaVersion` | *(empty)* | `Int` | Backing-store layout version (`5` in modern Chromium; versions `< 3` obsolete). |
| `0x01` (`1`) | `MaxDatabaseId` | *(empty)* | `Int` | Highest `database_id` allocated in this origin bucket. |
| `0x02` (`2`) | `DataVersion` | *(empty)* | `Int` (`64`-bit packed) | `IndexedDBDataFormatVersion` packed as `(int64(v8_version) << 32) \| uint32(blink_version)` via `EncodeInt` (e.g., V8 `v15` + Blink `v21` = `0x0000000F00000015` -> 5 bytes `15 00 00 00 0f`; V8 `v16` + Blink `v21` -> `15 00 00 00 10`; legacy pre-packed stores carry `0` in the upper 32 bits). |
| `0x03` (`3`) | `RecoveryBlobJournal` | *(empty)* | `BlobJournal` (`§6.2`) | Pending sidecar files queued for cleanup after interrupted transactions. |
| `0x04` (`4`) | `ActiveBlobJournal` | *(empty)* | `BlobJournal` (`§6.2`) | Sidecar files referenced by currently active deletion/commit journals. |
| `0x05` (`5`) | `EarliestSweepTime` | *(empty)* | `Int` | Windows-epoch microsecond timestamp scheduling next tombstone sweep. |
| `0x06` (`6`) | `EarliestCompactionTime` | *(empty)* | `Int` | Windows-epoch microsecond timestamp scheduling next LevelDB compaction. |
| `0x32` (`50`) | `ScopesPrefix` | Scope metadata suffix | Protobuf / binary | Transactional LevelDB scopes undo/cleanup metadata. |
| `0x64` (`100`) | Retired Database ID Entry | `database_id: VarInt` | *(empty or placeholder)* | Marks a previously allocated `database_id` whose database was dropped. |
| `0xC9` (`201`) | `DatabaseNameKey` | `origin: StringWithLength` + `db_name: StringWithLength` | `database_id: Int` | Maps `(origin_identifier, database_name)` to its numeric `database_id >= 1`. |

### 3.2 Database-Level Metadata Keys (`KeyPrefix(db_id, 0, 0)`)

For a specific `database_id >= 1`, keys begin with `KeyPrefix(db_id, 0, 0)` followed by `meta_type` (`1` byte):

| `meta_type` | Field Name | Key Suffix | Value Encoding | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` (`0`) | `ORIGIN_NAME` | *(empty)* | `String` (`WTF-16BE`) | Implicit-length WTF-16BE serialized origin identifier. |
| `0x01` (`1`) | `DATABASE_NAME` | *(empty)* | `String` (`WTF-16BE`) | Implicit-length WTF-16BE human-readable IndexedDB database name. |
| `0x02` (`2`) | `USER_STRING_VERSION` | *(empty)* | `String` (`WTF-16BE`) | Legacy string version field (superseded by integer `USER_VERSION`). |
| `0x03` (`3`) | `MAX_OBJECT_STORE_ID` | *(empty)* | `Int` | Highest `object_store_id` allocated within this database. |
| `0x04` (`4`) | `USER_VERSION` | *(empty)* | `VarInt` | Application integer schema version passed to `indexedDB.open(name, version)`. |
| `0x05` (`5`) | `BLOB_KEY_GENERATOR_CURRENT_NUMBER` | *(empty)* | `VarInt` | Next `blob_number` counter to allocate (`kBlobNumberGeneratorInitialNumber = 2`). |

### 3.3 ObjectStore Metadata Keys (`meta_type = 0x32` / `50`)

ObjectStore schema properties use key layout:
`KeyPrefix(db_id, 0, 0) || 0x32 || object_store_id (VarInt) || prop_byte (Byte)`

| `prop_byte` | Property Name | Value Encoding | Description |
| :--- | :--- | :--- | :--- |
| `0x00` (`0`) | `NAME` | `String` (`WTF-16BE`) | Object store name (no length prefix; fills entire value slice). |
| `0x01` (`1`) | `KEY_PATH` | `IDBKeyPath` (`§3.5`) | Primary key path definition (`null`, single property string, or array of strings). |
| `0x02` (`2`) | `AUTO_INCREMENT` | `Int` / `Bool` | `0x00` = disabled, non-zero (`0x01`) = key generator enabled. |
| `0x03` (`3`) | `EVICTABLE` | `Int` / `Bool` | Storage eviction hint flag. |
| `0x04` (`4`) | `LAST_VERSION` | `Int` | Monotonic record version counter incremented on each `PutRecord`. |
| `0x05` (`5`) | `MAX_INDEX_ID` | `Int` | Highest `index_id` allocated on this store (minimum baseline `30`). |
| `0x06` (`6`) | `HAS_KEY_PATH` | `Bool` | `0x01` if an inline `keyPath` is configured, else `0x00`. |
| `0x07` (`7`) | `KEY_GENERATOR_CURRENT_NUMBER` | `Int` | Current `autoIncrement` integer key counter (`>= 1`). |

Additional database-metadata namespace bytes for ObjectStores:

- `0x96` (`150`): Retired ObjectStore ID Registry entry (`KeyPrefix(db_id, 0, 0) || 0x96 || object_store_id: VarInt`) — useful in DFIR for detecting dropped object stores;
- `0xC8` (`200`): Legacy `ObjectStoreNames` lookup (`KeyPrefix(db_id, 0, 0) || 0xC8 || store_name: StringWithLength` -> `object_store_id: Int`).

### 3.4 Index Metadata Keys (`meta_type = 0x64` / `100`)

Secondary index schema properties use key layout:
`KeyPrefix(db_id, 0, 0) || 0x64 || object_store_id (VarInt) || index_id (VarInt) || prop_byte (Byte)`

| `prop_byte` | Property Name | Value Encoding | Description |
| :--- | :--- | :--- | :--- |
| `0x00` (`0`) | `NAME` | `String` (`WTF-16BE`) | Secondary index name. |
| `0x01` (`1`) | `UNIQUE` | `Bool` | `0x01` if duplicate index keys are disallowed; `0x00` otherwise. |
| `0x02` (`2`) | `KEY_PATH` | `IDBKeyPath` (`§3.5`) | Property path(s) indexed on target records. |
| `0x03` (`3`) | `MULTI_ENTRY` | `Bool` | `0x01` if array values expand into one index row per element. |

Additional index namespace bytes under `KeyPrefix(db_id, 0, 0)`:

- `0x97` (`151`): Retired Index ID Registry entry (`KeyPrefix(db_id, 0, 0) || 0x97 || object_store_id: VarInt || index_id: VarInt`);
- `0xC9` (`201`): Legacy `IndexNames` lookup (`KeyPrefix(db_id, 0, 0) || 0xC9 || object_store_id: VarInt || index_name: StringWithLength` -> `index_id: Int`).

### 3.5 `IDBKeyPath` Value Encoding

Modern `IDBKeyPath` values begin with a two-byte NUL sentinel `0x00 0x00` followed by a 1-byte `path_type`:

- **Null KeyPath (`path_type = 0x00`)**: Exact 3-byte sequence `00 00 00` (out-of-line keys).
- **String KeyPath (`path_type = 0x01`)**: `00 00 01 || StringWithLength(property_path)` (e.g., `"invoiceId"` -> `00 00 01 09 00 69 ... 00 64`).
- **Array KeyPath (`path_type = 0x02`)**: `00 00 02 || count (VarInt) || count * StringWithLength(element)` (compound key path).
- **Legacy Compatibility Rule**: If `len(value) < 3` or `value[0:2] != 0x00 0x00`, the entire value slice `MUST` be decoded directly as a single `WTF-16BE` `String`.

---

## 4. `IDBKey` Binary Encoding Tags & Record Value Envelopes

### 4.1 `IDBKey` Binary Tag Table

An encoded `IDBKey` begins with a 1-byte `key_tag` followed immediately by its type-specific payload:

| `key_tag` | W3C Key Type | Payload Layout | W3C `idb_cmp1` Sort Rank | Forensic Decoding Notes |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` (`0`) | `Null` | *(0 bytes)* | Invalid / internal sentinel | Not permitted in user data records. |
| `0x01` (`1`) | `String` | `StringWithLength` (`VarInt(N)` + `2N`B `WTF-16BE`) | Rank `3` | Length `N` counts 16-bit code units, not bytes. |
| `0x02` (`2`) | `Date` | `Double` (`8`B IEEE-754 `float64` LE) | Rank `2` | Milliseconds since Unix epoch (`1970-01-01T00:00:00Z`), signed float64. |
| `0x03` (`3`) | `Number` | `Double` (`8`B IEEE-754 `float64` LE) | Rank `1` (lowest user key) | All JavaScript numeric keys (including integers) serialize as 8-byte `float64`. |
| `0x04` (`4`) | `Array` | `count: VarInt` + `count * IDBKey` | Rank `5` (highest user key) | Recursive prefix-free concatenation of `count` child `IDBKey`s. |
| `0x05` (`5`) | `MinKey` | *(0 bytes)* | Rank `0` (range-scan floor) | Internal lower-bound cursor sentinel; never persisted as user record key. |
| `0x06` (`6`) | `Binary` | `Binary` (`VarInt(M)` + `M` raw bytes) | Rank `4` | Raw `ArrayBuffer` / TypedArray key bytes. |

### 4.2 `ObjectStoreData` Table (`index_id = 1`)

- **Key**: `KeyPrefix(db_id, os_id, 1) || EncodeIDBKey(primary_key)`
- **Value**: `record_version (VarInt) || serialized_value_envelope (Bytes)`

`record_version` is allocated monotonically per ObjectStore (`LAST_VERSION`) every time a record is inserted or overwritten. Immediately following `record_version (VarInt)` is the Blink/V8 `serialized_value_envelope` specified in `§5`.

### 4.3 `ExistsEntry` Table (`index_id = 2`) & Integer Encoding Asymmetry

- **Key**: `KeyPrefix(db_id, os_id, 2) || EncodeIDBKey(primary_key)`
- **Value**: `live_record_version (Int)` — **encoded via stripped little-endian `EncodeInt`, NOT `VarInt`.**

> **Normative Asymmetry Requirement**: Whenever `version >= 128`, `ObjectStoreData` and `IndexData` encode `version` using 7-bit LEB128 `VarInt` (for example, `version = 260` encodes as **`84 02`**), whereas `ExistsEntry` encodes the exact same integer using stripped 8-bit little-endian `EncodeInt` (`version = 260` encodes as **`04 01`**). Forensic parsers `MUST` decode `ObjectStoreData`/`IndexData` versions with `DecodeVarInt` and `ExistsEntry` versions with `DecodeInt`; comparing raw value prefixes byte-for-byte produces false staleness mismatches for every record modified or inserted after version `127`.

### 4.4 `IndexData` Table (`index_id >= 30`) & Lazy Staleness Reconciliation

- **Key**: `KeyPrefix(db_id, os_id, index_id) || EncodeIDBKey(index_key) || sequence_number (VarInt) || EncodeIDBKey(primary_key)`
  *(Note: `sequence_number` is an obsolete deduplication field retained for `idb_cmp1` compatibility and written as `0x00` in modern Chromium. Cursor lower-bound seek keys may omit `sequence_number` and `primary_key`, sorting before full keys sharing the same `index_key`. As detailed in `§2.3` Inversion 5, `CompareSuffix<IndexDataKey>` evaluates `primary_key` before `sequence_number` despite `sequence_number` appearing earlier on the wire.)*
- **Value**: `index_entry_version (VarInt) || EncodeIDBKey(primary_key)`

Chromium updates secondary indexes lazily during record mutation in many historical paths and crash states. An `IndexData` row is **live** in the active database state if and only if:

1. Its LevelDB `InternalKey` is not superseded by a deletion tombstone; **and**
2. An active `ExistsEntry(db_id, os_id, primary_key)` exists whose `DecodeInt(exists_value)` equals `DecodeVarInt(index_data_value.version)`.

In forensic investigations, **stale `IndexData` entries** (`index_entry_version < live_record_version`, or orphaned `IndexData` rows whose `ExistsEntry` was deleted) are high-value artifacts: they preserve prior indexed attribute values (such as a previous beneficiary IBAN, email address, or session token) even after the primary `ObjectStoreData` record was overwritten and compacted.

---

## 5. Blink `IDBValueWrapper` & V8 `SerializedScriptValue` Wire Envelope

### 5.1 Three-Way Outer Dispatch After `record_version (VarInt)`

Let `P` denote the byte slice of an `ObjectStoreData` value after consuming `record_version (VarInt)`. Chromium writes `P` in one of three outer formats depending on payload compressibility and the `64 KiB` (`kIDBWrapThreshold`) externalization threshold. Because a raw Blink v17 `SerializedScriptValue` always begins with `FF 11 FF <v8_ver>`, Chromium repurposes the non-`0xFF` third-byte encoding hole `FF 11 01` and `FF 11 02` as `IDBValueWrapper` post-processing opcodes:

| Leading Bytes of `P` | Envelope Mode | Remaining Layout of `P` | Decoding Procedure |
| :--- | :--- | :--- | :--- |
| `FF 11 01` | **Blob-Wrapped Large Value** (`kReplaceWithBlob`) | `blob_size: VarInt` + `blob_index: VarInt` | Locate entry `blob_index` (typically last) in the matching `BlobEntryKey` (`index_id=3`, MIME `"application/vnd.blink-idb-value-wrapper"`), read the external sidecar file (`§6.3`), and re-enter `§5.1` on those bytes (which may themselves begin with `FF 11 02` or `FF <blink_ver>`). |
| `FF 11 02` | **Inline Snappy-Compressed SSV** (`kCompressedWithSnappy`) | `raw_snappy_stream: Bytes` | Decompress `P[3:]` as a single unframed raw Google Snappy chunk (`uncompressed_length: VarInt` + Literal/Copy tags) to obtain the unwrapped Blink `SerializedScriptValue` (`§5.2`). Emitted when compressed size `<= 0.90 * uncompressed_size`. |
| `FF <ver>` (not `FF 11 01/02`) | **Direct Blink `SerializedScriptValue`** | Blink header (`§5.2`) + V8 stream (`§5.3`) [+ Trailer] | Parse directly per `§5.2`. |

> **Normative Re-Entry & Decompression Guardrails**: When unwrapping `IDBValueWrapper` envelopes across `§5.1`, a conformant forensic parser `MUST` bound wrapper re-entry depth to **`<= 2`** (permitting at most one externalized Blob indirection followed by one Snappy decompression: `FF 11 01 -> FF 11 02 -> FF <blink_ver>`), and `MUST` reject nested `FF 11 01 -> FF 11 01` or cyclic wrapper chains. Parsers `SHOULD` also enforce a configurable uncompressed Snappy allocation ceiling (for example, `<= 64 MiB` per record by default) to guard against decompression-bomb payloads on untrusted media.

### 5.2 Blink Outer Header & Wire Version 21+ Trailer (`0xFE` / `0xA0`)

1. **Blink Version Header**: `0xFF` (`kVersionTag`) followed by `blink_wire_version (VarInt)`.
2. **Legacy Blink (`blink_wire_version < 21`)**: Followed immediately by the inner V8 header `0xFF <v8_ver>` (or legacy Blink tags in pre-V8-serializer archives prior to Blink v16).
3. **Modern Blink (`blink_wire_version >= 21`, `0x15` in current Chromium)**: Immediately after `FF <ver>`, Blink emits a fixed 13-byte trailer pointer field:
   ```text
   Offset  Width  Field
   0x00    1 B    0xFF (Blink kVersionTag)
   0x01    1 B    0x15 (Blink wire version 21; VarInt)
   0x02    1 B    0xFE (kTrailerOffsetTag)
   0x03    8 B    trailer_offset (Uint64BE, byte offset from start of Blink buffer; 0 if no trailer)
   0x0B    4 B    trailer_size   (Uint32BE, byte length of trailer; 0 if no trailer)
   0x0F    ...    Inner V8 ValueSerializer stream starting with 0xFF <v8_version>
   ```
4. **Exposed-Interface Trailer (`trailer_size > 0`)**: Whenever one or more Blink host objects (`Blob`, `File`, `CryptoKey`, `DOMException`, `FileSystemHandle`, etc.) appear inside the value, Blink appends a trailer at `P[trailer_offset : trailer_offset + trailer_size]`. Parsers `MUST` verify `15 <= trailer_offset <= len(P)` and `trailer_offset + trailer_size <= len(P)` before slicing:
   - `0xA0` (`kTrailerRequiresInterfacesTag`, 1 byte)
   - `num_interfaces` (`Uint32BE`, 4 bytes big-endian)
   - `interface_tags` (`num_interfaces` raw 1-byte Blink `SerializationTag` codes, deduplicated in first-seen order, e.g., `0x4B` `'K'` for `CryptoKey`, `0x65` `'e'` for `FileIndex`).
   The inner V8 stream terminates strictly at `trailer_offset`.

### 5.3 Inner V8 `ValueSerializer` Stream & Reference Table (`0xFF <v8_ver>`)

The V8 stream begins with `0xFF` (`kVersion`) + `v8_version: VarInt` (`0x0F` = version `15` across wide Chromium releases; `0x10` = version `16` in newer V8 milestones, defined in `v8/src/objects/value-serializer.cc` as `kLatestVersion = 16`, which widens `ArrayBuffer` and `ArrayBufferView` byte lengths/offsets to full 64-bit `VarInt`). Zero-byte `0x00` (`kPadding`) bytes between tags `MUST` be skipped. Parsers `SHOULD` cap recursive V8 container nesting depth (for example, `<= 64` levels) on untrusted inputs.

**Stateful Reference Table (`kObjectReference = '^'` `0x5E`)**: Every allocated composite, boxed-primitive, or host object (`JSObject`, `JSArray`, `JSMap`, `JSSet`, `Date` `'D'`, `RegExp` `'R'`, boxed wrappers `'n'` `NumberObject` / `'y'` `TrueObject` / `'x'` `FalseObject` / `'z'` `BigIntObject` / `'s'` `StringObject`, `ArrayBuffer`, TypedArray/`DataView`, `Error` `'r'`, and Blink `kHostObject` instances) is assigned a sequential `0`-based integer `ref_id` **at the moment allocation begins** (before recursively decoding child properties/elements). A subsequent `0x5E ('^') || ref_id (VarInt)` token resolves to the previously allocated object `refs[ref_id]`, enabling both shared DAG sub-objects and cyclic self-references (`obj.self = obj`).

| V8 Tag Byte | ASCII | V8 Construct | Wire Payload Following Tag | Allocates `ref_id`? |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | NUL | `kPadding` | *(none; alignment no-op)* | No |
| `0x3F` | `'?'` | `kVerifyObjectCount` | `count: VarInt` *(legacy verification no-op prefix)* | No |
| `0x30` | `'0'` | `null` | *(none)* | No |
| `0x5F` | `'_'` | `undefined` | *(none)* | No |
| `0x2D` | `'-'` | `kTheHole` | *(none; elided sparse slot sentinel inside `DenseJSArray`)* | No |
| `0x54` / `0x46` | `'T'` / `'F'` | `true` / `false` | *(none)* | No |
| `0x49` | `'I'` | `Int32` | `Sint32` ZigZag `VarInt` (`(n << 1) ^ (n >> 31)`) | No |
| `0x55` | `'U'` | `Uint32` | `VarInt` (`0..2^32-1`) | No |
| `0x4E` | `'N'` | `Double` | `8`B IEEE-754 `float64` LE | No |
| `0x5A` | `'Z'` | `BigInt` | `bitfield: VarInt` (`bit0 = sign [0 = positive, 1 = negative]`, `bitfield >> 1 = byte_len`) + `byte_len` LE magnitude bytes | No |
| `0x22` | `'"'` | `OneByteString` | `byte_len: VarInt` + `byte_len` Latin-1 (`ISO-8859-1`) bytes | No |
| `0x53` | `'S'` | `Utf8String` | `byte_len: VarInt` + `byte_len` UTF-8 bytes | No |
| `0x63` | `'c'` | `TwoByteString` | `byte_len: VarInt` + `byte_len` **`WTF-16LE`** bytes | No |
| `0x44` | `'D'` | `JSDate` | `8`B IEEE-754 `float64` LE (Unix epoch milliseconds) | **Yes** |
| `0x52` | `'R'` | `JSRegExp` | `pattern: StringTag` + `flags_bitmask: VarInt` | **Yes** |
| `0x79` / `0x78` | `'y'` / `'x'` | `TrueObject` / `FalseObject` | *(none; boxed `new Boolean(true)` / `new Boolean(false)`)* | **Yes** |
| `0x6E` | `'n'` | `NumberObject` | `Double` (`8`B IEEE-754 `float64` LE; boxed `new Number(...)`) | **Yes** |
| `0x7A` | `'z'` | `BigIntObject` | `BigInt` payload (`bitfield: VarInt` + `byte_len` LE magnitude bytes; boxed `Object(1n)`) | **Yes** |
| `0x73` | `'s'` | `StringObject` | `StringTag` (`'"'` / `'S'` / `'c'`; boxed `new String(...)`) | **Yes** |
| `0x72` ... `0x2E` | `'r'` ... `'.'` | `JSError` (`kError`) | Subtags (`'E'`=`EvalError`, `'R'`=`RangeError`, `'F'`=`ReferenceError`, `'S'`=`SyntaxError`, `'T'`=`TypeError`, `'U'`=`URIError`, `'m'`+`StringTag` message, `'c'`+`Value` cause, `'s'`+`StringTag` stack) terminated by `'.'` (`0x2E`) | **Yes** |
| `0x6F` ... `0x7B` | `'o'` ... `'{'` | `JSObject` | Repeated `(key_val, prop_val)` until `'{'` (`0x7B`), followed by `num_properties: VarInt` | **Yes** (on `'o'`) |
| `0x41` ... `0x24` | `'A'` ... `'$'` | `DenseJSArray` | `length: VarInt` + `length` element values (`'-'` `0x2D` for holes) + zero or more `(key, val)` extra named properties until `'$'` (`0x24`) + `num_props: VarInt` + `length: VarInt` | **Yes** (on `'A'`) |
| `0x61` ... `0x40` | `'a'` ... `'@'` | `SparseJSArray` | `length: VarInt` + `(key, val)` pairs until `'@'` (`0x40`) + `num_pairs: VarInt` + `length: VarInt` | **Yes** (on `'a'`) |
| `0x3B` ... `0x3A` | `';'` ... `':'` | `JSMap` | Repeated `(k, v)` until `':'` (`0x3A`) + `2 * num_entries: VarInt` | **Yes** (on `';'`) |
| `0x27` ... `0x2C` | `'\''` ... `','` | `JSSet` | Repeated `elem` until `','` (`0x2C`) + `num_entries: VarInt` | **Yes** (on `'\''`) |
| `0x42` | `'B'` | `ArrayBuffer` | `byte_len: VarInt` + `byte_len` raw octets (or `'~'` resizable / `'t'` transferred / `'u'` shared) | **Yes** |
| `0x56` | `'V'` | `ArrayBufferView` | Postfix modifier immediately following backing `'B'`/`'~'`/`'t'`/`'u'` or `'^'`: `view_subtag: Byte` (`'b'`=`Int8`, `'B'`=`Uint8`, `'C'`=`Uint8Clamped`, `'w'`=`Int16`, `'W'`=`Uint16`, `'d'`=`Int32`, `'D'`=`Uint32`, `'h'`=`Float16`, `'f'`=`Float32`, `'F'`=`Float64`, `'q'`=`BigInt64`, `'Q'`=`BigUint64`, `'?'`=`DataView`) + `byte_offset: VarInt` + `byte_length: VarInt` [+ `flags: VarInt` in v14+] | **Yes** (distinct `ref_id`) |
| `0x5E` | `'^'` | `ObjectReference` | `ref_id: VarInt` -> resolves to `refs[ref_id]` | No |
| `0x5C` | `'\\'` | `HostObject` | Dispatches immediately to 1-byte Blink `SerializationTag` (`§5.4`) | **Yes** |

Parsers encountering an unrecognized V8 or Blink serialization tag `MUST` abort decoding of the current record and report the offending byte offset.

#### Postfix `ArrayBufferView ('V' / 0x56)` Peek & Dual-`ref_id` Rule

Unlike prefix container tags, V8 serializes a TypedArray or `DataView` as a **two-stage postfix sequence**:

1. First, V8 emits the backing `ArrayBuffer` token — either a fresh buffer (`'B'` / `'~'` / `'t'` / `'u'`, which allocates `ref_id = k` in `refs[]`) or an object reference `'^' || existing_buf_id` pointing to an already-allocated `ArrayBuffer` (allocating no new buffer ID).
2. Immediately after the backing `ArrayBuffer` bytes (skipping any `0x00` `kPadding`), V8 peeks/emits `0x56 ('V')` followed by `view_subtag`, `byte_offset`, `byte_length`, and (in V8 `v14+`) `flags`. The `ArrayBufferView` wrapper allocates **its own distinct `ref_id`** (`k + 1` when following a fresh `'B'`) and becomes the resulting value of the expression. If the next non-padding byte is not `0x56 ('V')`, the standalone `ArrayBuffer` itself is returned. Failing to assign both IDs shifts every subsequent `'^'` back-reference in the record by one.

### 5.4 Blink Host-Object Tags Escaped via `0x5C ('\\')` (Including `CryptoKey`)

When the V8 stream emits `0x5C ('\\')`, the very next byte is a Blink `SerializationTag`:

- **`0x69` (`'i'`, `kBlobIndexTag`)**: `index: VarInt` — zero-based index into the record's `BlobEntryKey` (`index_id = 3`) `ExternalObject` list (`kBlob`).
- **`0x65` (`'e'`, `kFileIndexTag`)**: `index: VarInt` — zero-based index into the record's `BlobEntryKey` (`index_id = 3`) `ExternalObject` list (`kFile`).
- **`0x4C` (`'L'`, `kFileListIndexTag`)**: `length: VarInt` + `length * (index: VarInt)` — array of `kFile` indices.
- **`0x6E` / `0x4E` (`'n'` / `'N'`, `FileSystemFileHandle` / `FileSystemDirectoryHandle`)**: `name: BlinkUtf8String (byte_len:VarInt + utf8)` + `ext_obj_index: VarInt` (referencing `kFileSystemAccessHandle` in `BlobEntryKey`).
- **`0x4B` (`'K'`, `kCryptoKeyTag` — Persisted WebCrypto Keys)**:
  ```text
  0x5C ('\') || 0x4B ('K') || subtag (1 B) || algorithm_params || usages_mask (VarInt) || key_data_len (VarInt) || key_data (Bytes)
  ```
  - **`subtag` & `algorithm_params` Wire Order**:
    - `0x01` (`kAesKeyTag`): `algorithm_id: VarInt` (`1`=AES-CBC, `9`=AES-GCM, `11`=AES-CTR, `12`=AES-KW) **followed by** `key_length_bytes: VarInt` (`16`, `24`, or `32`);
    - `0x02` (`kHmacKeyTag`): `key_length_bytes: VarInt` **followed by** `hash_algorithm_id: VarInt` (`5`=SHA-1, `6`=SHA-256, `7`=SHA-384, `8`=SHA-512);
    - `0x04` (`kRsaHashedKeyTag`): `algorithm_id: VarInt` (`3`=RSASSA-PKCS1-v1_5, `10`=RSA-OAEP, `13`=RSA-PSS) + `key_type: VarInt` (`1`=Public, `2`=Private) + `modulus_bits: VarInt` + `pub_exp_len: VarInt` + `pub_exp: Bytes` + `hash_algorithm_id: VarInt`;
    - `0x05` (`kEcKeyTag`): `algorithm_id: VarInt` (`14`=ECDSA, `15`=ECDH) + `key_type: VarInt` (`1`=Public, `2`=Private) + `named_curve: VarInt` (`1`=P-256, `2`=P-384, `3`=P-521);
    - `0x06` (`kNoParamsKeyTag`): `algorithm_id: VarInt` (`16`=HKDF, `17`=PBKDF2);
    - `0x07` / `0x08` / `0x09` (`kEd25519KeyTag` / `kX25519KeyTag` / `kNoParamsWithKeyTypeKeyTag`): `algorithm_id: VarInt` (`18`=Ed25519, `19`=X25519, `20`=ChaCha20-Poly1305, `21`=ML-DSA-44, `22`=ML-DSA-65, `23`=ML-DSA-87, `24`=ML-KEM-768, `25`=ML-KEM-1024, `26`=ML-KEM-768-X25519 per `web_crypto_sub_tags.h` in modern Chromium M133+) + `key_type: VarInt` (`1`=Public, `2`=Private, `3`=Secret).
  - **`usages_mask` Bitfield (`VarInt`)**: `bit 0 (0x01) = extractable`, `bit 1 (0x02) = encrypt`, `bit 2 (0x04) = decrypt`, `bit 3 (0x08) = sign`, `bit 4 (0x10) = verify`, `bit 5 (0x20) = deriveKey`, `bit 6 (0x40) = wrapKey`, `bit 7 (0x80) = unwrapKey`, `bit 8 (0x100) = deriveBits`, `bit 9 (0x200) = encapsulateKey`, `bit 10 (0x400) = encapsulateBits`, `bit 11 (0x800) = decapsulateKey`, `bit 12 (0x1000) = decapsulateBits`. *(Forensic note: even when `extractable == 0` blocks JavaScript `crypto.subtle.exportKey()`, Chromium's BoringSSL `SerializeKeyForClone` persists the raw symmetric bytes or PKCS#8/SPKI DER key material directly inside `key_data` on disk unless OS-level DPAPI/Keychain storage encryption is layered externally.)*

---

## 6. External `Blob` / `File` Table, Journals & Sidecar Path Resolution

### 6.1 `BlobEntryKey` (`index_id = 3`) & `ExternalObject` Value Stream

- **Key**: `KeyPrefix(db_id, os_id, 3) || EncodeIDBKey(primary_key)`
- **Value**: Concatenation of **one or more** `ExternalObject` records with **no leading array count** (parsers read sequentially until end-of-slice; zero-based position `i` corresponds to `BlobIndex(i)` / `FileIndex(i)` in `§5.4`):

| `object_type` (`1` B) | Variant | Fields Following `object_type` |
| :--- | :--- | :--- |
| `0x00` (`0`) | `kBlob` | `blob_number: VarInt` \|\| `mime_type: StringWithLength` \|\| `byte_size: VarInt` |
| `0x01` (`1`) | `kFile` | `blob_number: VarInt` \|\| `mime_type: StringWithLength` \|\| `byte_size: VarInt` \|\| `file_name: StringWithLength` \|\| `last_modified_win_us: VarInt` |
| `0x02` (`2`) | `kFileSystemAccessHandle` | `serialized_handle_token: Binary` (`VarInt(M)` + `M` bytes) |

`last_modified_win_us` records **microseconds elapsed since the Windows FILETIME epoch (`1601-01-01T00:00:00Z`)**. Conversion to Unix epoch microseconds (`1970-01-01T00:00:00Z`) subtracts `11,644,473,600,000,000` microseconds (`11644473600` seconds).

### 6.2 `RecoveryBlobJournal` & `ActiveBlobJournal` (`<0,0,0> + 0x03 / 0x04`)

Both global journal values store zero or more back-to-back `{database_id: VarInt, blob_number: VarInt}` pairs until EOF (no count prefix). In Chromium (`indexed_db_leveldb_coding.cc`), `DatabaseMetaDataKey::kAllBlobsNumber = 1` (encoded as a **single byte `0x01`** via `EncodeVarInt`, whereas `kInvalidBlobNumber = -1` is an in-memory error sentinel never written to disk); when `blob_number == 1`, the entire `<db_hex>` sidecar directory is slated for removal. Because `1` is reserved for `kAllBlobsNumber`, per-file allocation begins at `kBlobNumberGeneratorInitialNumber = 2`. During post-crash forensic acquisition, sidecar files listed in `ActiveBlobJournal` or `RecoveryBlobJournal` `MAY` still reside intact on disk even after their parent `ObjectStoreData` record was deleted.

### 6.3 On-Disk Hexadecimal Sidecar Path Resolution

Given `<blob_root>` (either `<origin_id>.indexeddb.blob` or `WebStorage/<bucket_id>/IndexedDB/indexeddb.blob`), `database_id >= 1`, and an allocated `blob_number >= 2`, Chromium (`content/browser/indexed_db/file_path_util.cc`) resolves the physical file path using **lowercase hexadecimal** components:

$$\text{Path} = \texttt{<blob\_root>/} \,\Vert\, \text{hex}_{\text{min}}(\text{database\_id}) \,\Vert\, \texttt{/} \,\Vert\, \text{hex}_{2}\!\left((\text{blob\_number} \gg 8) \mathbin{\&} \text{0xFF}\right) \,\Vert\, \texttt{/} \,\Vert\, \text{hex}_{\text{min}}(\text{blob\_number})$$

where:

- $\text{hex}_{\text{min}}(x)$ formats $x$ in lowercase hexadecimal **without** leading zeros (`printf("%" PRIx64, x)`); and
- $\text{hex}_{2}(y)$ formats byte $y$ (`bits 8..15`, the second-to-least-significant byte of `blob_number`) as **2-digit zero-padded** lowercase hexadecimal (`printf("%02x", y)`).

**Example**: For `database_id = 1` and `blob_number = 270` (`0x010e`), `(270 >> 8) & 0xFF = 0x01` -> `"01"`, and `270` -> `"10e"`, yielding:
`<origin_id>.indexeddb.blob/1/01/10e` *(not decimal `270`)*.

---

## 7. Physical LevelDB WAL (`.log`), Snappy SSTable (`.ldb`), Tombstone Semantics & Synthetic Test Vectors

### 7.1 LevelDB Write-Ahead Log (`.log`), Multi-Fragment Reassembly & Castagnoli `CRC32C`

1. **32 KiB Block Framing**: A `.log` file is partitioned into contiguous `32,768`-byte (`0x8000`) physical blocks. Physical records never cross a `32,768`-byte boundary; if `< 7` (`<= 6`) trailing bytes remain in a block, they are zero-padded and skipped. Pre-allocated zero-filled tail regions inside a `.log` file decode with `record_type == 0x00` (`kZeroType`).
2. **Fixed 7-Byte Physical Record Header**: Chromium links Google LevelDB (`third_party/leveldatabase/src/db/log_format.h`), which defines `kMaxRecordType = 4` and **always uses a 7-byte frame header** (even when `Options::reuse_logs` appends new 7-byte records into an existing `.log` file; cross-engine forensic tools `MUST NOT` apply RocksDB or Pebble's 11-byte `0x05..0x08` recyclable header layout to Chromium LevelDB `.log` files):
   - `masked_crc32c` (`uint32_le`, 4 bytes): Castagnoli `CRC32C` (reflected polynomial `0x82F63B78`) computed over `record_type (1 B) || payload (length B)` and masked via:
     $$\text{mask}(c) = \left(((c \gg 15) \mid (c \ll 17)) + \text{0xA282EAD8}\right) \bmod 2^{32}$$
   - `length` (`uint16_le`, 2 bytes): Byte length of `payload`.
   - `record_type` (`uint8`, 1 byte): `0x00 = ZERO` (pre-allocated zero padding), `0x01 = FULL`, `0x02 = FIRST`, `0x03 = MIDDLE`, `0x04 = LAST`.
3. **Multi-Fragment Reassembly & Crash-Tail Semantics**: When a logical `WriteBatch` spans multiple physical frames (`FIRST 0x02`, zero or more `MIDDLE 0x03`, and `LAST 0x04`), the 12-byte `WriteBatch` header appears **only once at the start of the `FIRST` payload**; subsequent `MIDDLE` and `LAST` payloads carry raw continuation bytes concatenated in order. If an unclean browser crash leaves a trailing incomplete fragment chain lacking `LAST (0x04)` at EOF, only that uncommitted tail transaction is discarded while all preceding complete frames remain valid.
4. **`WriteBatch` Payload**: Reassembled logical `WriteBatch` bytes begin with `base_sequence (uint64_le, 8 B)` and `entry_count (uint32_le, 4 B)`, followed by `entry_count` operations. The $i$-th operation (`0 <= i < entry_count`) receives sequence number `base_sequence + i`:
   - `0x01` (`kTypeValue`): `0x01 || user_key (Binary) || user_value (Binary)`
   - `0x00` (`kTypeDeletion`): `0x00 || user_key (Binary)` *(no value field)*.

### 7.2 LevelDB Sorted String Table (`.ldb` SSTable) & `InternalKey`

1. **48-Byte EOF Footer**: Every valid `.ldb` file ends with a `48`-byte footer:
   - Bytes `[0..39]`: `metaindex_handle (offset: VarInt, size: VarInt)` + `index_handle (offset: VarInt, size: VarInt)`, zero-padded to `40` bytes;
   - Bytes `[40..47]`: `uint64_le` magic constant `0xDB4775248B80FB57` (on-disk bytes: `57 fb 80 8b 24 75 47 db`).
2. **5-Byte Block Trailer**: Every referenced block at `(offset, size)` is followed immediately by `compression_type (1 B: 0x00 = None, 0x01 = Snappy)` and `masked_crc32c (uint32_le, 4 B)` computed over `block_bytes[0..size] || compression_type`.
3. **Prefix-Compressed Data Block & Restart Array**: Decompressed block bytes end with `restart_offsets[num_restarts] (uint32_le)` and `num_restarts (uint32_le)`. Entries from byte `0` up to the restart array encode:
   `shared_key_bytes (VarInt) || unshared_key_bytes (VarInt) || value_len (VarInt) || key_delta (unshared B) || value (value_len B)`
   where `full_internal_key = prev_internal_key[0 : shared_key_bytes] || key_delta` (resetting `shared_key_bytes = 0` at every restart offset).
4. **8-Byte `InternalKey` Trailer**: Every SSTable key is an `InternalKey` of length `len(user_key) + 8`:
   $$\text{InternalKey} = \text{user\_key} \;\Vert\; \text{uint64\_le}\!\left((\text{sequence\_56bit} \ll 8) \mid \text{value\_type\_8bit}\right)$$
   where `value_type` is `0x01` (`kTypeValue`) or `0x00` (`kTypeDeletion`). Within identical `user_key`s, `InternalKeyComparator` sorts `(sequence << 8) | value_type` in **descending** order so the newest state appears first.

### 7.3 Four-State Forensic Liveness & Recovery Semantics

When pooling all `InternalKey` observations from `MANIFEST`-active `.ldb` tables, uncompacted orphan `.ldb` files, and live `.log` WAL frames, grouping by canonical `user_key` and sorting by descending `sequence` yields four forensic states:

| Forensic State | Highest-Sequence Observation | Lower-Sequence Observations | Evidentiary Interpretation |
| :--- | :--- | :--- | :--- |
| **1. Active Live** | `value_type == 0x01` (matching `ExistsEntry` version) | None | Current active browser record. |
| **2. Mutated Live + Historical** | `value_type == 0x01` (`seq_new`) | One or more `0x01` (`seq_old < seq_new`) | Record was modified; older uncompacted payloads preserve pre-modification values. |
| **3. Deleted (Tombstoned)** | `value_type == 0x00` (`seq_del`) | One or more `0x01` (`seq_old < seq_del`) | Record was deleted via `delete()` / `clear()`, but pre-deletion payload remains recoverable until compaction drops both entries below the snapshot watermark. |
| **4. Stale Index / Sidecar Orphan** | `IndexData` `version != ExistsEntry` (or `BlobJournal` uncollected file) | Any | Primary record moved on or was deleted while secondary index / sidecar file still retains historical attribute or binary attachment. |

---

### 7.4 Reproducible Synthetic Hexadecimal Test Vectors (`TV-01` .. `TV-04`)

`TV-01` through `TV-04` below are four independent, self-contained synthetic test fixtures (comprising 20 canonical sub-vectors in total) generated and bit-for-bit verified by the companion pure-stdlib Python script `verify_indexeddb_spec_vectors.py` using a clean-room commercial remittance scenario (`origin = https_portal.meridian-logistics.example_0`, database `settlement_ledger`, invoice `INV-2026-0841`, amount `GBP 18,400.00`).

#### Test Vector 1 (`TV-01`): `KeyPrefix` Packing & Schema Metadata (`§2–§3`)

Encodes Global `SchemaVersion = 5`, `DatabaseNameKey("https_portal.meridian-logistics.example_0", "settlement_ledger") -> db_id = 1`, and `ObjectStoreMetaDataKey(db=1, os=1, KEY_PATH) -> StringKeyPath("invoiceId")`:

- `TV-01-SCHEMA-KEY`: `0000000000`
- `TV-01-SCHEMA-VAL`: `05`
- `TV-01-DBNAME-KEY`: `00000000c92900680074007400700073005f0070006f007200740061006c002e006d006500720069006400690061006e002d006c006f0067006900730074006900630073002e006500780061006d0070006c0065005f0030110073006500740074006c0065006d0065006e0074005f006c00650064006700650072`
- `TV-01-DBNAME-VAL`: `01`
- `TV-01-OSKP-KEY`: `00010000320101`
- `TV-01-OSKP-VAL`: `000001090069006e0076006f00690063006500490064`

| Vector ID | Byte Offset | Hex Slice | Decoded Meaning |
| :--- | :--- | :--- | :--- |
| `TV-01-OSKP-KEY` | `0x00..0x03` | `00 01 00 00` | `KeyPrefix(db=1, os=0, idx=0)` (Database 1 metadata) |
| `TV-01-OSKP-KEY` | `0x04..0x06` | `32 01 01` | `0x32` (`ObjectStoreMetaDataKey`), `os_id=1` (`VarInt`), `prop=1` (`KEY_PATH`) |
| `TV-01-OSKP-VAL` | `0x00..0x03` | `00 00 01 09` | Typed `IDBKeyPath` sentinel `00 00`, `type=1` (`String`), `9` UTF-16 code units |
| `TV-01-OSKP-VAL` | `0x04..0x15` | `00 69 .. 00 64` | `WTF-16BE` `"invoiceId"` (`18` bytes) |

#### Test Vector 2 (`TV-02`): `ObjectStoreData`, `ExistsEntry` Asymmetry (`version=260`), `IndexData` & Blink v21 / V8 v15 `SerializedScriptValue` with `kObjectReference` + `CryptoKey` (`§4–§5`)

Encodes primary key `String("INV-2026-0841")` at `version = 260` (`VarInt` `84 02` in `ObjectStoreData` and `IndexData` vs `EncodeInt` `04 01` in `ExistsEntry`), with a Blink v21 (`ff 15 fe ...`) + V8 v15 (`ff 0f`, chosen for broad cross-milestone compatibility) JSObject containing `amountGbp: 18400.0` (encoded here via IEEE-754 `HeapNumber` tag `'N'` `00 00 00 00 00 f8 d1 40`; note V8 `MAY` also emit integer-valued numbers within `int32` bounds via `Smi`/`Int32` tag `'I'`), nested `beneficiary` (`ref_id = 1`), shared back-reference `payoutTarget: ^1` (`5e 01`), and a 128-bit `AES-GCM` `CryptoKey` (`5c 4b 01 09 10 07 10 ...`) plus Blink interface trailer `a0 00 00 00 01 4b`:

- `TV-02-OSD-KEY`: `00010101010d0049004e0056002d0032003000320036002d0030003800340031`
- `TV-02-OSD-VAL`: `8402ff15fe00000000000000a100000006ff0f6f2209696e766f6963654964220d494e562d323032362d303834312209616d6f756e744762704e0000000000f8d140220b62656e65666963696172796f22046962616e2216474232394e57424b36303136313333313932363831397b01220c7061796f75745461726765745e01220861756469744b65795c4b0109100710000102030405060708090a0b0c0d0e0f7b05a0000000014b`
- `TV-02-EXISTS-KEY`: `00010102010d0049004e0056002d0032003000320036002d0030003800340031`
- `TV-02-EXISTS-VAL`: `0401`
- `TV-02-IDX-LIVE-KEY`: `0001011e01160047004200320039004e00570042004b0036003000310036003100330033003100390032003600380031003900010d0049004e0056002d0032003000320036002d0030003800340031`
- `TV-02-IDX-LIVE-VAL`: `8402010d0049004e0056002d0032003000320036002d0030003800340031`

| Vector ID | Byte Offset (Full Value; SSV `P` starts at `0x02`) | Hex Slice | Decoded Meaning |
| :--- | :--- | :--- | :--- |
| `TV-02-OSD-VAL` | `0x00..0x01` | `84 02` | `record_version = 260` (`VarInt`: `(0x04) \| (0x02 << 7) = 260`) |
| `TV-02-OSD-VAL` | `0x02..0x10` | `ff 15 fe 00..a1 00000006` | Blink v21 (`ff 15`), trailer at SSV offset `0xA1` (`161`), size `6` bytes |
| `TV-02-OSD-VAL` | `0x11..0x13` | `ff 0f 6f` | V8 v15 (`ff 0f`), `'o'` (`BeginJSObject`, allocates `ref_id = 0`) |
| `TV-02-OSD-VAL` | `0x7E..0x7F` | `5e 01` | `'^'` (`kObjectReference`) -> `ref_id = 1` (`beneficiary` sub-object) |
| `TV-02-OSD-VAL` | `0x8A..0xA0` | `5c 4b 01 09 10 07 10 00..0f` | `'\\'` + `'K'` (`CryptoKey`), `AES` (`01`), `AES-GCM` (`09`), `16`B, usages `0x07` |
| `TV-02-OSD-VAL` | `0xA3..0xA8` | `a0 00 00 00 01 4b` | Blink trailer (`0xA0`), `1` required interface (`0x4B` = `'K'`) |
| `TV-02-EXISTS-VAL` | `0x00..0x01` | `04 01` | `live_record_version = 260` via `EncodeInt` (`0x04 + 0x01*256 = 260`) |

#### Test Vector 3 (`TV-03`): Inline Snappy `IDBValueWrapper` (`0xFF 0x11 0x02`), `FileIndex`, `BlobEntryKey` & Hex Sidecar Path (`§5.1, §6`)

Encodes an independent Snappy-compressed `ObjectStoreData` value (`84 02 ff 11 02 ...`) referencing `FileIndex(0)` (`5c 65 00`), paired with `BlobEntryKey` (`index_id = 3`) describing `kFile` `blob_number = 270` (`0x010e >= 2`), MIME `"application/pdf"`, size `49,152` bytes (`80 80 03`), filename `"remittance_INV-2026-0841.pdf"`, Windows-epoch timestamp `2026-11-15T09:30:00Z` (`13,439,208,600,000,000` us -> `VarInt` `80 ac a9 b5 b9 dc ef 17`), and `ActiveBlobJournal` entry `(db=1, blob=270)`, resolving to `https_portal.meridian-logistics.example_0.indexeddb.blob/1/01/10e`:

- `TV-03-OSD-SNAPPY-VAL`: `8402ff110260f040ff15fe000000000000005a00000006ff0f6f220a6174746163686d656e745c650022046e6f7465222f4d4552494449414e2d41554449542d5245462d303834312d1d181d1820317b02a00000000165`
- `TV-03-BLOB-KEY`: `00010103010d0049004e0056002d0032003000320036002d0030003800340031`
- `TV-03-BLOB-VAL`: `018e020f006100700070006c00690063006100740069006f006e002f0070006400668080031c00720065006d0069007400740061006e00630065005f0049004e0056002d0032003000320036002d0030003800340031002e00700064006680aca9b5b9dcef17`
- `TV-03-JOURNAL-KEY`: `0000000004`
- `TV-03-JOURNAL-VAL`: `018e02`

#### Test Vector 4 (`TV-04`): LevelDB `.log` 7-Byte `FULL` & Multi-Fragment (`FIRST` + `LAST`) `WriteBatch` Frames & Snappy `.ldb` SSTable Tombstone Recovery (`§7.1–§7.3`)

Encodes (1) a single 7-byte-header `.log` `FULL` frame (`record_type = 0x01`, `masked_crc32c = 0x3101eb9d`, `base_sequence = 500`, `count = 2`) inserting `INV-2026-0840` at `seq = 500` and deleting `INV-2026-0839` (`kTypeDeletion = 0x00`) at `seq = 501`; (2) the exact same 132-byte `WriteBatch` split across two 7-byte-header physical frames as a synthetic reader-conformance multi-fragment fixture (production LevelDB writers fragment across 32 KiB block boundaries) — `FIRST` (`record_type = 0x02`, `64` payload bytes carrying the 12-byte `WriteBatch` header, `masked_crc32c = 0x057f3504`) followed by `LAST` (`record_type = 0x04`, `68` continuation bytes, `masked_crc32c = 0x56690dc4`); and (3) a complete valid Snappy-compressed `.ldb` SSTable (`magic = 0xdb4775248b80fb57`) retaining **both** the `seq = 501` deletion tombstone (`InternalKey` trailer `00 f5 01 00 00 00 00 00`) and the uncompacted `seq = 420` prior record (`InternalKey` trailer `01 a4 01 00 00 00 00 00`, containing historical IBAN `"GB82WEST12345698765432"`):

- `TV-04-WAL-FRAME`: `9deb0131840001f40100000000000002000000012000010101010d0049004e0056002d0032003000320036002d0030003800340030330dff15fe000000000000000000000000ff0f6f22046962616e2216474232394e57424b36303136313333313932363831397b01002000010101010d0049004e0056002d0032003000320036002d0030003800330039`
- `TV-04-WAL-FRAGMENTED`: `04357f05400002f40100000000000002000000012000010101010d0049004e0056002d0032003000320036002d0030003800340030330dff15fe000000000000000000000000ffc40d69564400040f6f22046962616e2216474232394e57424b36303136313333313932363831397b01002000010101010d0049004e0056002d0032003000320036002d0030003800330039`
- `TV-04-SSTABLE`: `b201bc00280000010101010d0049004e0056002d0032003000320036002d003000380033003900f501000000000020083301a4090b0c0cff15fe01081104a8ff0f6f22046962616e2216474238325745535431323334353639383736353433327b011d0b3334003001f40941000d1d4101041d4158474232394e57424b36303136313333313932363831397b0538010501a63f8588000000000100000000c0f2a1b000280300010101010d0049004e0056002d0032003000320036002d003000380034003001f4010000000000009001000000000100000000ba077bc2950108a201360000000000000000000000000000000000000000000000000000000000000000000057fb808b247547db`

---

## 8. References & Prior Art

### 8.1 Normative Format & Protocol References

1. Bradner, S., *Key words for use in RFCs to Indicate Requirement Levels*, BCP 14, RFC 2119 (1997); Leiba, B., *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*, BCP 14, RFC 8174 (2017).
2. W3C Recommendation, *Indexed Database API 3.0*, <https://www.w3.org/TR/IndexedDB-3/>.
3. The Chromium Authors (`BSD-3-Clause`, Chromium `main` / M132–M144 baseline), *IndexedDB LevelDB Coding & Backing Store Format* (`content/browser/indexed_db/indexed_db_leveldb_coding.{h,cc}`, `content/browser/indexed_db/indexed_db_data_format_version.h`, `content/browser/indexed_db/instance/leveldb/backing_store.cc` [relocated from legacy `content/browser/indexed_db/indexed_db_backing_store.*`], `content/browser/indexed_db/file_path_util.cc`, and `third_party/blink/renderer/modules/indexeddb/idb_value_wrapping.{h,cc}`).
4. The Chromium Authors (`BSD-3-Clause`, Chromium `main` / M132–M144 baseline), *Blink Core, Blink Modules & V8 Script Value Serialization Wire Format* (`third_party/blink/renderer/bindings/core/v8/serialization/{serialization_tag.h,trailer_writer.cc,v8_script_value_serializer.cc}`, `third_party/blink/renderer/bindings/modules/v8/serialization/{web_crypto_sub_tags.h,v8_script_value_serializer_for_modules.cc}`, and `v8/src/objects/value-serializer.cc`).
5. Dean, J., and Ghemawat, S. (`BSD-3-Clause`), *Google LevelDB Log and Table File Formats* (`third_party/leveldatabase/src/db/log_format.h`, <https://github.com/google/leveldb/blob/main/doc/log_format.md>, <https://github.com/google/leveldb/blob/main/doc/table_format.md>).
6. Google Inc. (`BSD-3-Clause`), *Snappy Compression Format Description*, <https://github.com/google/snappy/blob/main/format_description.txt>.

### 8.2 Informative DFIR Prior Art

1. Google Inc. (`Apache-2.0`), *`dfindexeddb` — Python CLI and library for forensic analysis of IndexedDB and LevelDB structures*, <https://github.com/google/dfindexeddb>.
2. Caithness, A. / CCL Solutions Group (`BSD-3-Clause`), *`ccl_chromium_reader` (`ccl_chromium_indexeddb`) — Reference forensic research and Python reader for Chromium IndexedDB, SessionStorage, and LevelDB*, <https://github.com/cclgroupltd/ccl_chromium_reader>.
3. Metz, J. (`GFDL-1.3+`), *`libyal/dtformats` — Digital forensics documentation of browser cache and storage formats*, <https://github.com/libyal/dtformats>.
