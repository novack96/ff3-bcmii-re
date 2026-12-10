# Ford Focus MK3 (MY2012) BCMii Assembly Rebuild & VBF v2.3 Packing Reference

This document is the technical reference for reassembling reverse-engineered **MC9S12XEP768** (**HCS12X** + **XGATE**) assembly listings back into binary flash blocks, Motorola S-Record (`.s19`), Intel HEX (`.hex`), linear flash images (`_flash_linear.bin`), and Ford/Volvo **VBF v2.3** flash containers for the Focus MK3 BCMii (`BV6N-14C094-AS` application firmware and `BV6N-14C095-AS` local configuration data).

---

## 1. Overview & Pipeline Architecture

```text
  disasm/BV6N-14C094-AS_full.asm  (or disasm/pages/page_*.asm, optionally edited with -- / ??)
  + optional --patch <overlay.asm> (ORG / .arch hcs12x|xgate / labels / .equ / directives)
  + extracted/<part>/memory_map.json
  + --fallback-blocks-dir extracted/<part>  (for omitted <=2-unique-byte fill/trailer blocks)
          |
          v
  tools/asm_rebuild.py  <--->  tools/hcs12x_asm.py
    - Parses Ghidra listings & symbol labels (25,182 symbols in full app)
    - Decodes full .db "..." C strings beyond Ghidra's 8-byte hex column
    - Reassembles HCS12X & XGATE instructions (hybrid or full reassemble mode)
    - Applies two-pass --patch overlays into 24-bit Ghidra flash space (0x400000..0x7FFFFF)
    - Slices memory into exact manifest VBF block boundaries (preserving VBF block order)
          |
          v
  build/<part>/
    ├── blocks/blk_<NN>_0x<ADDR>_len_0x<LEN>.bin   (individual VBF block payloads)
    ├── <part>_flash_linear.bin                    (0xFF-gap-filled linear Ghidra span)
    ├── <part>.s19                                 (Motorola S28 S-Record, 24-bit VBF addresses)
    ├── <part>.hex                                 (Intel HEX with 0x04 extended linear records)
    └── build_manifest.json                        (CRCs, SHA-256s, assembly stats, provenance)
          |
          v
  tools/vbf_pack.py  (--blocks-dir | --srec | --ihex) + extracted/<part>/header.txt
    - Preserves exact block sequence from manifest (never sorts blocks by address)
    - Computes per-block CRC-16/CCITT-FALSE trailers
    - Computes IEEE CRC-32 over binary section and patches file_checksum in raw header bytes
          |
          v
  build/<part>.VBF
          |
          v
  tools/vbf_unpack.py --verify-only build/<part>.VBF
  (optional --compare vbf/<part>.VBF for byte-for-byte & SHA-256 verification)
```

Core tooling files:
- [hcs12x_asm.py](../tools/hcs12x_asm.py) — Self-contained two-pass HCS12X + XGATE V3 assembler and Ghidra listing self-test (`1,831` lines).
- [asm_rebuild.py](../tools/asm_rebuild.py) — Listing parser, string/directive decoder, patch overlay driver, multi-format emitter, and VBF build orchestrator (`863` lines).
- [vbf_pack.py](../tools/vbf_pack.py) — VBF v2.x packer, raw header patcher, SREC/IHEX parsers, and byte-level comparator (`470` lines).
- [vbf_unpack.py](../tools/vbf_unpack.py) — VBF v2.x parser, verifier, unpacker, and Ghidra block-coalescing manifest generator (`399` lines).

---

## 2. Host Toolchain Findings & Self-Contained Python Assembler (`tools/hcs12x_asm.py`)

### Host Environment & Absence of Cross-Toolchain
Inspection of the build host established:
- **Available**: Python `3.14.10`, host `x86_64` GCC (`16.2.1`) / binutils, Rust (`rustc 1.61.0`), and Ghidra `12.2-1` (requires `JAVA_HOME=/usr/lib/jvm/java-27-openjdk` per [AGENTS.md](../AGENTS.md)).
- **Not installed**: No `m68hc12-elf-as`, `m68hc11-elf-as`, `m9s12x-elf-as`, `xgate-elf-as`, `as12`, or `srec_cat` cross-tools exist in `PATH`.

Rather than introducing external compiler dependencies, [hcs12x_asm.py](../tools/hcs12x_asm.py) implements a zero-dependency Python assembler covering both the **16-bit HCS12X CPU** and the **MC9S12XEP768 XGATE V3 RISC coprocessor**.

### Syntax & Addressing Capabilities
- **Ghidra-compatible syntax**: Matches the disassembly emitted by [BcmVbfAnalyzeAndExport.java](../tools/ghidra_scripts/BcmVbfAnalyzeAndExport.java), including `IX`/`IY`/`SP`/`PC` register names, `0x...` and `...h` hex literals, and 24-bit Ghidra flash targets (`0x400000..0x7FFFFF`) on branches, `JMP`, `JSR`, and `CALL`.
- **Standard Motorola/Freescale aliases**: Accepts `X`/`Y` aliases for `IX`/`IY`, `,X` shorthand for `0,X`, `$` hex and `%` binary prefixes, optional `#` on XGATE immediates, and built-in register constants (`GPAGE=0x0010`, `DIRECT=0x0015`, `RPAGE=0x0016`, `EPAGE=0x0017`, `PPAGE=0x0030`).
- **Two-pass patch engine (`assemble_patch_file`)**: Supports `ORG` / `.ORG` / `@<addr>`, `.arch hcs12x` / `.arch xgate`, `label:` definitions, `.equ` / `EQU` / `NAME = VALUE` constants, `;` comments, and directives (`.byte`, `.db`, `.dbz`, `.word`, `.dw`, `.fill`, `.ascii`, `.asciz`, `.string`, `.cstr`).

### Verified Self-Test & Full-Image Reassembly Benchmarks

Running `python3 tools/hcs12x_asm.py --self-test` verifies XGATE and fixed upper flash assembly directly against Ghidra's exported listings:

```text
XGATE  (page_E1.asm 0x784400..0x784936): 551/551 (100.0%)
HCS12X (fixed_FF_C000.asm): matched=3148, attempted=3148, total=3149 (100.00% of attempted, 99.97% of total), unsupported=0, errors=1, wrong_bytes=0
  ERROR: 0x7FD3C3: 'CPS 0x7fd3c4' (CPS address out of 16-bit unsigned range (0..0xFFFF): 0x7fd3c4) raw=8f
```

Full-application reassembly of [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm) via `tools/asm_rebuild.py --mode reassemble`:

| Scope | Source File | Attempted / Matched | Accuracy | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **XGATE V3 (`0x784400..0x784936`)** | [page_E1.asm](../disasm/pages/page_E1.asm) | `551 / 551` | **100.00%** | 0 mismatches, 0 unsupported |
| **HCS12X Fixed Upper Flash** | [fixed_FF_C000.asm](../disasm/fixed_FF_C000.asm) | `3,148 / 3,148` attempted (`3,149` total) | **100.00%** (0 wrong bytes) | 1 Ghidra `CPS` overlap artifact at `0x7FD3C3` (`8F`) |
| **Full Application (`BV6N-14C094-AS`)** | [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm) | `163,425 / 163,453` attempted (`164,112` instr. lines) | **99.98%** (`0` unsupported mnemonics) | `28` non-minimal encodings; `659` Ghidra overlap/data-as-code errors (`658` `CPS` + `1` at `0x78863A`) |

In `--mode reassemble` (without `--strict`), `asm_rebuild.py` also reassembles all `204,519` non-string directives and decodes all `7` `.db "..."` string lines (`368,638` total listing lines), falling back to listing raw bytes only for the `28` non-minimal encodings and `659` overlap/data-as-code artifacts, yielding a **byte-for-byte identical** `BV6N-14C094-AS.VBF`.

---

## 3. VBF v2.3 Binary Format & Bit-Exact Packing Rules (`tools/vbf_pack.py`)

### Binary Layout

A Ford/Volvo VBF v2.3 file consists of a plain-ASCII C-like `header { ... }` block immediately followed by a sequence of big-endian binary data blocks with no padding or separator between blocks:

```text
+-------------------------------------------------------------------+
| ASCII Header:  vbf_version = 2.3; ... header { ... }              |
| (ends immediately at the balanced closing '}' of header { ... })  |
+-------------------------------------------------------------------+
| Block 0: [uint32_be address][uint32_be length][payload][uint16_be crc16] |
| Block 1: [uint32_be address][uint32_be length][payload][uint16_be crc16] |
| ...                                                               |
| Block N-1                                                         |
+-------------------------------------------------------------------+
```

### Checksums
1. **Per-block trailer (`uint16_be`)**: **CRC-16/CCITT-FALSE** (`poly = 0x1021`, `init = 0xFFFF`, `xorout = 0x0000`, non-reflected) computed over the block's `payload` bytes only (excluding the 4-byte `address` and 4-byte `length` fields). Implemented in `crc16_ccitt_false()` in [vbf_unpack.py](../tools/vbf_unpack.py#L55-L65).
2. **Header `file_checksum` (`0xXXXXXXXX;`)**: Standard **IEEE CRC-32** (`zlib.crc32(binary_section) & 0xFFFFFFFF`) computed over the entire binary section starting at the very first byte immediately after the header's closing `}`.

### Mixed Header Line Endings (`VBF CONVERT ver. 3.7.0`)
Original headers generated by `VBF CONVERT ver. 3.7.0` contain **mixed line endings** (`\r\n` vs `\n`):
- General header lines, comments, braces, and `file_checksum` end with CRLF (`\r\n`).
- Individual `erase = { ... }` lines end with LF only (`\n`).

Verified measurements on extracted headers:
- [extracted/BV6N-14C094-AS/header.txt](../extracted/BV6N-14C094-AS/header.txt): `2,968` bytes (`40` `\r\n` sequences, `44` bare `\n` sequences).
- [extracted/BV6N-14C095-AS/header.txt](../extracted/BV6N-14C095-AS/header.txt): `1,047` bytes (`40` `\r\n` sequences, `1` bare `\n` sequence).

**Rule**: Never normalize line endings or re-encode `header.txt` as normalized text. [vbf_pack.py](../tools/vbf_pack.py#L167-L209) reads and patches `header.txt` strictly as raw `bytes`:
- Replaces the `file_checksum = ...;` value in place.
- Leaves `// Blocks:` and `// Bytes:` untouched when block count and total payload byte count match the header comments, updating them only if a modified build changes those counts.

### Critical Block Ordering Rule (Do Not Sort by Address)

> [!CAUTION]
> **NEVER sort VBF blocks by address when packing.** `pack_vbf_bytes()` and `pack_vbf_from_manifest()` serialize blocks in the exact `memory_map.json` / `build_manifest.json` sequence.

In [BV6N-14C094-AS.VBF](../vbf/BV6N-14C094-AS.VBF), the first 47 blocks (`0..46`) ascend from `0x00D08000` through `0x00FFABF0`, while **block #47** (`0x00FF8000..0x00FF801F`, 32 bytes) is intentionally placed **last** in the stream:
- Block #47 contains `VECT_TRAMP_00..06` (reset vector, clock monitor, COP reset, and primary interrupt trampolines at `0xFF:C000..0xFF:C01F`, jumping to `Reset_Entry` at `0xC24E`).
- Flashing the reset/boot vector block last acts as an **ECU flash-commit marker**: if flashing is interrupted mid-transfer (power loss or CAN drop), `0xFF8000` remains erased (`0xFF`), preventing the bootloader from transferring control to a partially flashed application image.
- Sorting blocks by address breaks both bit-exact VBF reproduction and this flash-safety ordering.

### Equivalent Packing Sources (`--blocks-dir`, `--srec`, `--ihex`)
`tools/vbf_pack.py` (and `tools/asm_rebuild.py --pack-from`) can pack from any of three intermediate representations:
- `--blocks-dir` / `--pack-from blocks`: Reads each `blk_<NN>_*.bin` file directly in manifest order.
- `--srec` / `--pack-from srec`: Parses Motorola S-Record (`S0`/`S1`/`S2`/`S3`/`S5`–`S9`) into an address-to-byte map and slices each manifest `(vbf_address, length)` span in manifest order.
- `--ihex` / `--pack-from ihex`: Parses Intel HEX (`00`–`05` records, including `04` Extended Linear Address) into an address-to-byte map and slices each manifest span in manifest order.

All three paths (`--blocks-dir`, `--srec`, and `--ihex`) have been verified to produce **byte-for-byte identical** output (`682,517` bytes, SHA-256 `4735672e7c500cef264360ae4bc7fe855523e48da07aec78f69248282a4b2f12`) against `vbf/BV6N-14C094-AS.VBF`.

---

## 4. Disassembly Export Edge Cases & Compiler/Architecture Quirks

Reconstructing original firmware bytes directly from Ghidra assembly listings exposed six distinct edge cases that `tools/asm_rebuild.py` and `tools/hcs12x_asm.py` handle explicitly.

### 4.1 `.db "..."` 8-Byte Hex Column Truncation (209 Bytes)
In [BcmVbfAnalyzeAndExport.java](../tools/ghidra_scripts/BcmVbfAnalyzeAndExport.java#L410-L412), the hex-bytes column is capped at `Math.min(bytes.length, 8)`. For defined C string items (`.db "..."`), only the first 8 bytes appear in the hex column even though the full string literal is printed in the operand column.

Across [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm), **7 string items** (`56` hex-column bytes vs. `265` actual payload bytes = **209 truncated bytes**) are affected:

| Ghidra Addr | Logical | Hex Col | Decoded Bytes | Truncated | Next Item | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0x753111` | `D4:B111` | 8 B | 30 B | 22 B | `0x75312F` | `"GHIJKLMNOPQRSTUVWXYZ[\\]^_`abc\0"` |
| `0x7531E8` | `D4:B1E8` | 8 B | 78 B | 70 B | `0x753236` | `"40123456789:...z{\0"` |
| `0x753273` | `D4:B273` | 8 B | 93 B (`92 + 1` NUL pad) | 85 B | `0x7532D0` | Ghidra consumed 1 extra NUL byte at `0x7532CF` (`span == len(decoded) + 1`) |
| `0x7FC572` | `FF:C572` | 8 B | 17 B | 9 B | `0x7FC583` | `"ABCDEFGHJKLMNPQR\0"` |
| `0x7FC591` | `FF:C591` | 8 B | 17 B | 9 B | `0x7FC5A2` | `" ABCDEFGHJKLMNPQ\0"` |
| `0x7FCBE0` | `FF:CBE0` | 8 B | 18 B | 10 B | `0x7FCBF2` | `"DS-BV6N-14A073-BE\0"` (hardware part string) |
| `0x7FCBF8` | `FF:CBF8` | 8 B | 12 B | 4 B | `0x7FCC04` | `"00000000000\0"` |

`asm_rebuild.py` (`_decode_db_string()`) always unescapes the `.db "..."` string literal, appends `\0`, checks that the first 8 bytes match the raw hex column, and appends the extra `0x00` pad byte when `next_addr_in_file - addr == len(decoded) + 1` on the same page (`0x7532CF`).

### 4.2 Blocks Omitted from `disasm/` by `uniqueBytes <= 2`
[BcmVbfAnalyzeAndExport.java](../tools/ghidra_scripts/BcmVbfAnalyzeAndExport.java#L446-L448) skips exporting disassembly for blocks with `spec.uniqueBytes <= 2`:
- **`BV6N-14C094-AS` blocks `00..03` (`PPAGE 0xD0..0xD3`)**: Four `16,384`-byte blocks (`65,536` bytes total, `0x00D08000`–`0x00D3BFFF` / Ghidra `0x740000`–`0x74FFFF`) filled uniformly with `0x3F` (`SWI`, `unique_bytes = 1`).
- **`BV6N-14C095-AS` block `02`**: `2` bytes at `0x00FCBFF8..0x00FCBFF9` (Ghidra `0x7F3FF8..0x7F3FF9`, payload `0xCBBA`, `unique_bytes = 2`).

Passing `--fallback-blocks-dir extracted/<part>` supplies these missing ranges without modifying the ASM listings. `build_manifest.json` records per-block provenance in `source` and `provenance_summary`:
- `asm`: fully reconstructed from ASM (or `asm+patch` if touched by `--patch`).
- `fill_fallback`: omitted uniform-fill block (`len(set(payload)) == 1`, i.e., `PPAGE 0xD0..0xD3`).
- `ref_fallback`: omitted non-uniform reference block (i.e., `0x00FCBFF8` `0xCBBA` in `BV6N-14C095-AS`).

### 4.3 Intra-Page Gaps & Split Instructions
During Ghidra import, [write_ghidra_manifest()](../tools/vbf_unpack.py#L310-L342) coalesces same-page blocks whose gap is `<= 0x20` bytes (filling small gaps with `0xFF`) so instructions crossing block boundaries disassemble cleanly:
- **Split trampoline at `0x00FF801E` (`0x7FC01E`)**: `VECT_TRAMP_06` (`06 E8 1E 00 00` — `JMP 0xE81E` + 2 zero bytes) spans **block #47** (`0x00FF8000..0x00FF801F`, ending in `06 E8`) and **block #44** (`0x00FF8020..0x00FF81EE`, starting with `1E 00 00`).
- **1-byte intra-page gap at `0x00FF81EF` (`0x7FC1EF`)**: Sits between block #44 (`0x00FF8020..0x00FF81EE`, 463 bytes) and block #45 (`0x00FF81F0..0x00FFAA04`, 10,261 bytes), coalesced into `FLASH_PFF_8000` with `0xFF` for Ghidra.
- **Other intra-page gaps**: `PPAGE 0xE0` has an erased-only region `0x00E0A000` (`0x2000` bytes) with no data block; `PPAGE 0xE1` has a gap between `0x00E18936` and `0x00E18A00`; `PPAGE 0xF4` has a gap between `0x00F49255` and `0x00F49300`; `PPAGE 0xFF` has a gap between `0x00FFAA04` and `0x00FFABF0`.

`asm_rebuild.py` (`reconstruct_blocks()`) slices back strictly on each manifest entry's `[vbf_address, vbf_address + length)` boundary, so intra-page gaps are excluded from the output VBF blocks while split instructions like `0x00FF801E` remain seamless across blocks #47 and #44.

### 4.4 XGATE Odd-`Rb` Bit-5 Offset Printing Quirk
In Ghidra's XGATE Sleigh specification, `LDW`/`STW` (and byte load/store) offset printing leaks bit 0 of the base register `Rb` into bit 5 (`0x20`) of the printed 5-bit unsigned offset when `Rb` is odd (`R1`, `R3`, `R5`, `R7`), emitting offsets in the range `0x20..0x3F` instead of `0x00..0x1F`.

Example from [disasm/pages/page_E1.asm](../disasm/pages/page_E1.asm):
```text
0x78440E [E1:840E]  4A E0                     LDW R2,(R7,0x20)
0x784436 [E1:8436]  5A E0                     STW R2,(R7,0x20)
0x78448C [E1:848C]  4A 62                     LDW R2,(R3,0x22)
```
For `4A E0` (`01001_010_111_00000`), `Rd = R2` (`010`), `Rb = R7` (`111`), and the encoded `off5` field is `0x00` (`00000`) — not `0x20`. [hcs12x_asm.py](../tools/hcs12x_asm.py#L443-L451) handles this transparently: if `(rb & 1) == 1` and `0x20 <= off <= 0x3F`, it encodes `off5 = off & 0x1F`.

### 4.5 HCS12X Overlapping-Instruction Compiler Trick (`8F` / `CPS #imm16`)
The original HCS12X compiler (Metrowerks/Cosmic style size optimization) uses `CPS #imm16` (`8F hh ll`, 3 bytes) as a 1-byte skip prefix to bypass an immediately following 2-byte instruction (typically `C6 xx` `LDAB #xx` or `C7` `CLRB`). When a branch target lands on the inner instruction, Ghidra truncates the `CPS` at the branch target into a 1-byte instruction `8F`, leaving an unencodable 1-byte `CPS` in the linear listing:

```text
0x7FD3C2 [FF:D3C2]  C7                        CLRB
0x7FD3C3 [FF:D3C3]  8F                        CPS 0x7fd3c4
0x7FD3C4 [FF:D3C4]  C6 01                     LDAB #0x1
```
Executed sequentially from `0x7FD3C3`, the CPU executes `8F C6 01` (`CPS #0xC601`), overwriting `CCR` flags harmlessly and continuing at `0x7FD3C6`; branched to at `0x7FD3C4`, the CPU executes `C6 01` (`LDAB #0x1`).

This pattern occurs at **658 sites** across `BV6N-14C094-AS_full.asm` (plus 1 data-disassembled-as-code line at `0x78863A` `4B 03 4B` `CALL 0x3, IX,0x4b`, making **659** total `fallback_error` lines in `--mode reassemble`).

### 4.6 Non-Minimal Original Compiler Encodings (28 Sites)
In `--mode reassemble`, `28` instructions assemble to a shorter/canonical encoding than the original compiler emitted (`fallback_non_minimal = 28`):
- **20× extended `0x0010` (`GPAGE`) addressing** instead of 8-bit direct mode:
  - `18× STAB 0x10`: compiler emitted extended `7B 00 10` (3 bytes) instead of direct `5B 10` (2 bytes), e.g., `0x7B013C`.
  - `1× STAA 0x10` at `0x7B76EE`: compiler emitted `7A 00 10` instead of `5A 10`.
  - `1× BRSET 0x10,0x1b,0x7b7df2` at `0x7B7DED`: compiler emitted extended `1E 00 10 1B 00` instead of direct `4E 10 1B 01`.
- **7× loop-branch (`DBEQ`/`DBNE`/`TBEQ`/`TBNE`/`IBNE`) bit-3 `0x08` don't-care postbyte**: e.g., `0x758D6F TBEQ SP,0x758d76` encoded as `04 4F 04` instead of `04 47 04` (bit 3 is ignored by HCS12X hardware on `0x04` loop-primitive postbytes).
- **1× 9-bit indexed `JMP 0x5, IX`** at `0x7AC9EC`: compiler emitted 9-bit indexed `05 E0 05` (3 bytes) instead of 5-bit constant-offset indexed `05 05` (2 bytes).

In default `--mode hybrid` (or `--mode reassemble` without `--strict`), original raw bytes are preserved at these unmodified lines so byte-for-byte identity with factory VBFs is maintained. If you edit any of those lines in ASM (clearing their hex column to `--` or `??`) or override them via `--patch`, `hcs12x_asm.py` emits the canonical encoding.

---

## 5. ECU-Side Integrity Trailers & Vehicle Flashing Safety

> [!WARNING]
> **Passing `vbf_unpack.py --verify-only` (VBF `CRC32=PASS` and `CRC16=PASS`) validates only VBF container transport integrity.** Neither `asm_rebuild.py` nor `vbf_pack.py` recalculates any ECU-internal application or configuration checksums/signatures.

Before flashing any **modified** payload onto a live BCMii, account for the ECU-side trailers present in both VBFs:

1. **`BV6N-14C094-AS` Block #46 (`0x00FFABF0..0x00FFABFB` / Ghidra `0x7FEBF0..0x7FEBFB` / `FF:EBF0..FF:EBFB`)**:
   - **Length**: `12` bytes (`ec72594b148aa83dcc59531f`, `crc16 = 0x276E`).
   - **Location**: Immediately precedes the bootloader boundary at `0x00FFAC00` (`0x7FEC00`), inside the application `0xFF` erase region (`0x00FF8000`, length `0x00002C00`).
   - **Role**: Application footer / integrity / signature trailer checked by the protected bootloader (`0xEC00..0xFFFF`) or startup validation before committing/booting the application.
2. **`BV6N-14C095-AS` Block #02 (`0x00FCBFF8..0x00FCBFF9` / Ghidra `0x7F3FF8..0x7F3FF9` / `FC:BFF8..FC:BFF9`)**:
   - **Length**: `2` bytes (`0xCBBA`, `crc16 = 0xD130`).
   - **Role**: Local configuration trailer at the end of the `0x00FCB000..0x00FCBFF9` calibration/configuration erase block (`length = 0x00001000`).

When `asm_rebuild.py --compare <orig.VBF>` detects payload differences against the original VBF, it prints an explicit reminder to stderr that `0x00FFABF0` / `0x00FCBFF8` are not automatically recalculated. Reverse-engineer and verify the bootloader's verification routine against `0x00FFABF0` and `0x00FCBFF8` before flashing modified firmware to vehicle hardware.

---

## 6. Practical Workflows & Exact Commands

All commands below assume the repository root (`.`) as working directory.

### 6.1 Bit-Exact Rebuild of `BV6N-14C094-AS.VBF` (Hybrid & Full Reassembly)

**Hybrid mode** (default — uses raw listing hex bytes for unmodified lines, decodes `.db "..."` strings, reassembles edited `--`/`??` lines and `--patch` overlays):
```bash
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C094-AS \
  --out-dir build/BV6N-14C094-AS \
  --mode hybrid \
  --pack-vbf build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF
```

**Full reassembly mode** (reassembles all `164,112` instruction lines and `204,526` directive lines from mnemonics/operands, falling back to raw bytes only on the `28` non-minimal encodings and `659` overlap/data artifacts):
```bash
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C094-AS \
  --out-dir build/BV6N-14C094-AS \
  --mode reassemble \
  --pack-vbf build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF
```

**Packing from `.s19` or `.hex` intermediate artifacts** (change `--pack-from blocks` to `srec` or `ihex`):
```bash
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C094-AS \
  --out-dir build/BV6N-14C094-AS \
  --pack-from srec \
  --pack-vbf build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF
```

### 6.2 Bit-Exact Rebuild of `BV6N-14C095-AS.VBF`

```bash
python3 tools/asm_rebuild.py \
  --asm disasm/pages/page_FC.asm \
  --manifest extracted/BV6N-14C095-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C095-AS \
  --out-dir build/BV6N-14C095-AS \
  --mode hybrid \
  --pack-vbf build/BV6N-14C095-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C095-AS.VBF
```

### 6.3 Patching Workflow A: Standalone `--patch` Overlay

Create a standalone patch file (e.g., `my_patch.asm`) using 24-bit Ghidra flash addresses (`0x400000..0x7FFFFF`) with `ORG` (or `.ORG` / `@<addr>`), `.arch hcs12x` / `.arch xgate`, local labels, constants (`.equ` / `EQU` / `=`), and directives (`.byte`, `.db`, `.dbz`, `.word`, `.dw`, `.fill`, `.asciz`):

```asm
; Example multi-section patch for MC9S12XEP768 (HCS12X + XGATE)
.arch hcs12x
ORG 0x7FC01E
    JMP 0xE81E

.arch xgate
ORG 0x78440E
xg_patch:
    LDW R2, (R7, 0x20)
    RTS
```

Preview compiled patch bytes directly with `tools/hcs12x_asm.py`:
```bash
python3 tools/hcs12x_asm.py my_patch.asm
# Expected output for the example above:
# 0x7FC01E: 06 e8 1e
# 0x78440E: 4a e0 02 00
```

Apply one or more `--patch` files during rebuild (omit `--compare` when intentionally modifying firmware, or inspect the diff report):
```bash
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C094-AS \
  --patch my_patch.asm \
  --out-dir build/BV6N-14C094-AS_patched \
  --pack-vbf build/BV6N-14C094-AS_patched.VBF \
  --verify
```

### 6.4 Patching Workflow B: Inline Editing in `disasm/` (`--` or `??`)

To edit an instruction or data item directly in a disassembled listing (for example in `disasm/pages/page_D6.asm` or a copied listing) without changing its byte length:
1. Replace the raw hex bytes column with `--` or `??` (e.g., `?? ?? ??` or `--`) so `asm_rebuild.py` does not reuse the stale hex bytes in `--mode hybrid`.
2. Edit the mnemonic/operands on that line.
3. Rebuild with `--asm`; `asm_rebuild.py` assembles every `--`/`??` line using `hcs12x_asm` and increments `assembled_edited` in `build_manifest.json`.

Example inline edit:
```text
; Before:
0x7FC01E [FF:C01E]  06 E8 1E                  JMP 0xe81e
; After (triggers reassembly of this line in hybrid mode):
0x7FC01E [FF:C01E]  --                        JMP 0xe820
```

> [!IMPORTANT]
> Inline edits must preserve instruction byte length (because subsequent lines in Ghidra listings carry fixed `0x...` address prefixes). For size-changing patches or new code caves, use `--patch`.

### 6.5 Direct `vbf_pack.py` Invocation & Verification

Pack directly from an already-built `blocks/`, `.s19`, or `.hex` artifact:
```bash
# Pack from blocks directory
python3 tools/vbf_pack.py \
  --header extracted/BV6N-14C094-AS/header.txt \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --blocks-dir build/BV6N-14C094-AS/blocks \
  -o build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF

# Pack from Motorola S-Record (.s19)
python3 tools/vbf_pack.py \
  --header extracted/BV6N-14C094-AS/header.txt \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --srec build/BV6N-14C094-AS/BV6N-14C094-AS.s19 \
  -o build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF

# Pack from Intel HEX (.hex)
python3 tools/vbf_pack.py \
  --header extracted/BV6N-14C094-AS/header.txt \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --ihex build/BV6N-14C094-AS/BV6N-14C094-AS.hex \
  -o build/BV6N-14C094-AS.VBF \
  --verify \
  --compare vbf/BV6N-14C094-AS.VBF
```

Standalone VBF integrity verification:
```bash
python3 tools/vbf_unpack.py --verify-only \
  build/BV6N-14C094-AS.VBF \
  build/BV6N-14C095-AS.VBF
```

---

## 7. Reference Table of Verified Outputs

| Artifact | File Size | Block Count | Payload Bytes | Linear Span (`0xFF`-filled) | CRC-32 (`file_checksum`) | SHA-256 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [vbf/BV6N-14C094-AS.VBF](../vbf/BV6N-14C094-AS.VBF) | `682,517` B | `48` | `679,069` B | `—` | `0x1AE71F03` | `4735672e7c500cef264360ae4bc7fe855523e48da07aec78f69248282a4b2f12` |
| [build/BV6N-14C094-AS.VBF](../build/BV6N-14C094-AS.VBF) | `682,517` B | `48` | `679,069` B | `—` | `0x1AE71F03` | `4735672e7c500cef264360ae4bc7fe855523e48da07aec78f69248282a4b2f12` |
| [BV6N-14C094-AS_flash_linear.bin](../build/BV6N-14C094-AS/BV6N-14C094-AS_flash_linear.bin) | `781,308` B | `—` | `—` | `0x740000..0x7FEBFB` | `—` | `182731e9b5bf2202aef5898fc37f1cd493e02de04317fbfb93927a9b4278aa24` |
| [BV6N-14C094-AS.s19](../build/BV6N-14C094-AS/BV6N-14C094-AS.s19) | `1,634,067` B | `48` | `679,069` B | `—` | `—` | `—` |
| [BV6N-14C094-AS.hex](../build/BV6N-14C094-AS/BV6N-14C094-AS.hex) | `1,613,514` B | `48` | `679,069` B | `—` | `—` | `—` |
| [vbf/BV6N-14C095-AS.VBF](../vbf/BV6N-14C095-AS.VBF) | `3,644` B | `3` | `2,567` B | `—` | `0x791068CA` | `8a933fd5c25d1cb69b54c0ddea74bc899d822f334e3f5a3067818d1ad8d7949b` |
| [build/BV6N-14C095-AS.VBF](../build/BV6N-14C095-AS.VBF) | `3,644` B | `3` | `2,567` B | `—` | `0x791068CA` | `8a933fd5c25d1cb69b54c0ddea74bc899d822f334e3f5a3067818d1ad8d7949b` |
| [BV6N-14C095-AS_flash_linear.bin](../build/BV6N-14C095-AS/BV6N-14C095-AS_flash_linear.bin) | `4,090` B | `—` | `—` | `0x7F3000..0x7F3FF9` | `—` | `553fb9ffae3a8792f9ca1a5fa10fb3ee844bbc7bfb2bfe5e6a3a6c968e67806f` |
| [BV6N-14C095-AS.s19](../build/BV6N-14C095-AS/BV6N-14C095-AS.s19) | `6,230` B | `3` | `2,567` B | `—` | `—` | `—` |
| [BV6N-14C095-AS.hex](../build/BV6N-14C095-AS/BV6N-14C095-AS.hex) | `6,146` B | `3` | `2,567` B | `—` | `—` | `—` |
