---
name: ford-bcm-vbf-re
description: Triage, verify, unpack, memory-map, reverse engineer, reassemble/patch (HCS12X + XGATE), and repack Ford/Volvo VBF v2.x automotive ECU firmware (MC9S12XEP768 BCMii modules) into .bin/.s19/.hex/.VBF using Python and Ghidra headless.
---

# Ford/Volvo VBF & MC9S12XEP768 (HCS12X) Reverse Engineering Skill

Use this skill when working with `.vbf` / `.VBF` automotive firmware files in this workspace or analyzing Ford/Volvo MC9S12XEP768 (HCS12X + XGATE) ECU images.

## Step 1: Triage VBF Headers First

Never assume a `.vbf` file matches the target ECU by directory or filename alone. Inspect the ASCII header fields before extracting:
- `ecu_address`: `0x726` = BCMii / CEM (Body Control Module); `0x7E0` = PCM (Powertrain Control Module).
- `sw_part_type`: `SBL` (RAM secondary bootloader), `EXE` (application code), `DATA` (local configuration), `SIGCFG` (signal configuration).
- `sw_part_number`: e.g. `BV6N-14C097-AC` (BCMii SBL, latest), `BV6N-14C094-AS` (BCMii EXE), `BV6N-14C095-AS` (BCMii Local Config), `BV6N-14C403-BA` (BCMii SIGCFG), `BV61-14C204-*` (PCM EXE).
- `call` (on `SBL` files) distinguishes MCU families sharing `ecu_address = 0x726`:
  - `0x00001100` (`BV6N-14C097-AB`/`AC`) = Focus MK3 **MC9S12XEP768** RAM SBL.
  - `0x40002000` (`DV6T`/`F1DT`/`F1FT`/`GV6T-14C097-*`) = Focus MK3.5 PowerPC/MPC56xx (**incompatible**).
  - `0x00000410` (`6G9T`/`7G9T`/`AG9T`/`BG9T-14C097-*`) = Mondeo/S-Max M32C (**incompatible**); `0x00000000` = Transit (**incompatible**).
- `erase`: confirms the target flash layout:
  - `0x00D08000`–`0x00FF8000` (`0x4000` page strides) = Freescale/NXP **MC9S12XEP768 (16-bit HCS12X)** paged flash (`(PPAGE << 16) | 0x8000`).
  - `0x80020000` / `0xA0300000` = 32-bit PCM flash (e.g., TriCore/MPC), **not** HCS12X.

## Step 2: Verify & Unpack VBF v2.x

Run `tools/vbf_unpack.py`:

```bash
python3 tools/vbf_unpack.py vbf/BV6N-14C094-AS.VBF vbf/BV6N-14C095-AS.VBF \
  --out-dir extracted \
  --merge-srec extracted/BV6N-14C094-AS_with_config.s19 \
  --ghidra-manifest extracted/ghidra_blocks.tsv
```

Key VBF v2.x binary format facts:
- Header ends at the balanced closing `}` of `header { ... }`.
- Binary blocks immediately follow: `uint32_be address`, `uint32_be length`, `length` payload bytes, `uint16_be crc16`.
- Block CRC-16: **CRC-16/CCITT-FALSE** (`poly=0x1021`, `init=0xFFFF`, `xorout=0x0000`) over payload bytes.
- `file_checksum`: standard **IEEE CRC-32** over all bytes from `header_end` to EOF.
- Always coalesce directly adjacent intra-page blocks (e.g., `0x00FF8000` len `0x20` + `0x00FF8020` len `0x1CF`) before disassembling so multi-byte instructions crossing block boundaries (`0xC01E`) stay intact.

## Step 3: Map MC9S12XEP768 to Ghidra `HCS-12X:BE:24:default`

Per `/opt/ghidra/Ghidra/Processors/HCS12/data/languages/HCS_HC12.sinc`:
- **Flash translation**: `GhidraAddr = 0x400000 | (PPAGE << 14) | (VBF_Addr & 0x3FFF)`
  - `PPAGE 0xFD` (`0x7F4000..0x7F7FFF`) is fixed at CPU logical `0x4000..0x7FFF` (do **not** map `0x4000..0x7FFF` to `0xFE` on MC9S12XEP768).
  - `PPAGE 0xFF` (`0x7FC000..0x7FFFFF`) is fixed at CPU logical `0xC000..0xFFFF`.
  - `PPAGE 0xD0..0xFC` map to CPU logical `0x8000..0xBFFF` when `PPAGE` context register equals the page byte.
- **Hardware spaces** (create as uninitialized blocks so references resolve):
  - `0x000000..0x0003FF`: I/O Registers (volatile)
  - `0x0F4000..0x0FDFFF`: Paged RAM (`RPAGE 0xF4..0xFD`)
  - `0x0FE000..0x0FFFFF`: Fixed RAM (`RPAGE 0xFE..0xFF`)
  - `0x13FC00..0x13FFFF`: Fixed D-Flash / EEPROM (`EPAGE 0xFF`)
  - `0x7FEC00..0x7FFFFF`: Bootloader ROM (`0xEC00..0xFFFF`, read/exec)
- **Context Registers**:
  - Set `PPAGE = page` on every flash block `0x400000 | (page << 14)`.
  - Set `XGATE = 1` on XGATE coprocessor code blocks (e.g., `0x784400..0x784936` in `PPAGE 0xE1`).

## Step 4: Seed & Run Ghidra Headless

Important environment requirement: Ghidra 12.2-1 requires JDK 25+. Set `JAVA_HOME=/usr/lib/jvm/java-27-openjdk`:

```bash
JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
  "$PWD/ghidra_proj" BCMii_BV6N_14C094_AS \
  -import "$PWD/extracted/ghidra_bins/FLASH_PFF_8000.bin" \
  -loader BinaryLoader -processor HCS-12X:BE:24:default -cspec default \
  -noanalysis -overwrite \
  -scriptPath "$PWD/tools/ghidra_scripts" \
  -postScript BcmVbfAnalyzeAndExport.java "$PWD"
```

### Critical Seeding Gotchas
1. Seed the 5-byte bootloader-redirected trampoline table at `0x7FC000..0x7FC1EE` (`99` × `JMP $addr16` + `00 00`) and all `JMP` targets before `analyzeAll()`.
2. Iteratively follow `CALL` (`0x4A addr16 ppage`), `JSR` (`0x16 addr16`), and `JMP` (`0x06 addr16`) targets — including `0x4000..0x7FFF` (`PPAGE 0xFD`) and `0xC000..0xEBFF` (`PPAGE 0xFF`) — **before** `analyzeAll()`, otherwise `Basic Constant Reference Analyzer` turns un-disassembled functions into `DAT_*` data items and blocks disassembly.
3. Verify `isConfigData` range bounds carefully (only `0x00FCB000..0x00FCBFFF` is non-executable configuration data; `0x00FD8000` and `0x00FF8000` must remain executable).
4. **RAM-resident SBLs** (`BV6N-14C097-AC`, logical `0x1000..0x2DE3`, `call = 0x1100`): import flat binary with `-loader-baseAddr 0x0FD000` (`RPAGE = 0xFD`, `PPAGE = 0xFF`, `GPAGE = 0x00`, `XGATE = 0`) and run `-postScript SblAnalyzeAndExport.java` so `0x1000..0x2DE3` maps contiguously across `0x0FD000..0x0FEDE3`.

## Step 5: Rebuild & Pack Back to `.bin` / `.s19` / `.hex` / `.VBF`

Use the self-contained Python 3 HCS12X + XGATE assembler and VBF packer (no external `m68hc12` cross-toolchain required):

```bash
# Bit-exact rebuild of BV6N-14C094-AS (hybrid or --mode reassemble)
python3 tools/asm_rebuild.py \
  --asm disasm/BV6N-14C094-AS_full.asm \
  --manifest extracted/BV6N-14C094-AS/memory_map.json \
  --fallback-blocks-dir extracted/BV6N-14C094-AS \
  --out-dir build/BV6N-14C094-AS \
  --pack-vbf build/BV6N-14C094-AS.VBF \
  --header extracted/BV6N-14C094-AS/header.txt \
  --verify --compare vbf/BV6N-14C094-AS.VBF
```

### Critical Rebuild & Packing Gotchas
1. Label each deduction/ conclusions as CONFIRMED, INFERRED, or UNKNOWN with the exact instructions/addresses backing it.
2. Do not guess unverified struct offsets, magic numbers or algorithm names without concrete evidence; state what extra disassembly or memory data would confirm them.
3. **Never reorder VBF blocks**: Block #47 (`0x00FF8000`, 32 bytes) is intentionally last as the ECU flash-commit marker.
4. **Preserve raw `header.txt` bytes**: Volvo `VBF CONVERT ver. 3.7.0` headers mix `\r\n` and `\n` line endings; only patch `file_checksum = 0xXXXXXXXX;` (and `// Blocks:`/`// Bytes:` if counts change).
5. **Ghidra export gaps**: `.db "..."` strings >8 bytes are truncated in the hex column (decode C string + `\0`), and `uniqueBytes <= 2` omits `PPAGE 0xD0..0xD3` (`0x3F` fill) and `14C095` block #02 (`0x00FCBFF8`, `0xCBBA`).
6. **ECU integrity trailers & flash set**:
   - Required BCMii flash set (in session order): `BV6N-14C097-AC.vbf` (`SBL`, loads first) + `BV6N-14C094-AS.VBF` (`EXE`) + `BV6N-14C095-AS.VBF` (`DATA`) + optional `BV6N-14C403-BA.vbf` (`SIGCFG` for full reflash). Do not flash `BV6N-14C097-AB.vbf` (older SBL) or `BV61-14C204-*` (PCM).
   - `BV6N-14C097-AC` delegates UDS `0x31`/`0x34`/`0x36`/`0x37` to the masked Primary Bootloader ROM (`0xEC00..0xFFFF`) via vtable `0xFEC8` (`LDY 0x113F`), so SBL analysis alone cannot confirm how `0x00FFABF0..0x00FFABFB` (12 B) or `0x00FCBFF8..0x00FCBFF9` (`0xCBBA`) are checked. Dump `0x7FEC00..0x7FFFFF` via BDM or test on a spare bench BCMii before flashing modified payloads to a live vehicle.
5. **ISA & compiler quirks when patching/reassembling**:
   - **XGATE odd-`Rb` bit-5 offset**: Ghidra prints `0x20..0x3F` for `LDW`/`STW` offsets when the base register is odd (`R1`/`R3`/`R5`/`R7`); `tools/hcs12x_asm.py` handles both forms.
   - **HCS12X `8F` (`CPS #imm16`) overlap trick**: 658 sites use `8F` to skip a 2-byte `LDAB #imm`; Ghidra linearly truncates `8F` to 1 byte (use `--mode hybrid` or default non-strict `--mode reassemble`).
   - Run `python3 tools/hcs12x_asm.py --self-test` after modifying the assembler, and `python3 tools/vbf_unpack.py --verify-only <out.VBF>` after packing.

### Surgical Code-Cave Patching (`--patch`)
1. **Code Caves (`PPAGE 0xD0..0xD3`)**: VBF blocks `#0..#3` (`0x00D08000..0x00D3BFFF`, Ghidra `0x740000..0x74FFFF`) are unreferenced `0x3F`-filled flash pages already present in the VBF erase/block manifest. Place new HCS12X hook routines there (e.g., `ORG 0x74C000` / `D3:8000`) and jump in via a 4-byte `CALL <addr16>, <ppage>` replacing an existing 4-byte `CALL` site—zero instruction boundary shifts and no VBF header/erase changes.
2. **`CALL` Stack-Frame Offset**: HCS12X `CALL` pushes **3 bytes** (`PPAGE`, `RTN_H`, `RTN_L`), so caller stack local `k, SP` is located at `k + 3, SP` inside a paged hook callee.
3. **Isolated Output & Block-Diff Verification**:
   - Build patched images to a separate `--out-dir` and `--pack-vbf` path (keep stock `build/BV6N-14C094-AS.VBF` untouched).
   - Diff `build/<patched>/blocks/` against `extracted/BV6N-14C094-AS/blocks/` to verify only the intended hook block and code-cave block changed, and hand-verify emitted opcodes and relative branch offsets.
4. **REA MCP Boundary**: REA's `open_binary` does not support HCS12X paged flash or VBF patching (and its Ghidra provider fails if the MCP server starts under JDK 8). Use `disasm/`, `JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless`, and `tools/asm_rebuild.py --patch` directly.
5. **Assembler Directive Literal Quirk (`tools/hcs12x_asm.py`)**: `assemble_directive()` does **not** expand `.equ`/`=` symbols inside `.byte`/`.word` directives; use numeric literals for data patches (e.g., `patches/comfort_turn_signal_count_14c095.asm`), whereas instruction operands expand symbols normally (e.g., `patches/comfort_turn_signal_count_14c094.asm`).

## Step 6: Subsystem Knowledge & Reference Docs
- `docs/bcm_memory_map.md`: Flash memory layout, VBF block mapping, and top functions.
- `docs/boot_and_vectors.md`: Reset/startup chain (`0x7FC24E` -> `0x7FC258` -> `0x7FC1F0` -> `D6:93A6`), reverse-ordered 99-vector trampoline table (`0xFFFE - 2*i`), `SWI` RTOS context switch (`0x7FD653`), and `_Startup_CopyDown` RAM layout (`0x0F8000..0x0FFF1B`).
- `docs/xgate_and_config.md`: XGATE initialization (`EA:9DDE` routing CAN0/1/2 RX/TX + PIT + ATD to XGATE via `INT_CFADDR`/`INT_CFDATA`, `XGMCTL=0xFBC1`), `E1:8400` XGATE code, S12X peripheral register map, and `GPAGE=0x7F`/`0x7D` access patterns for `BV6N-14C095-AS` (`0x7F3000`) and `PPAGE 0xF4` tables (`0x7D0000`).
- `docs/rebuild_and_vbf_packing.md`: Complete reassembly (`tools/hcs12x_asm.py`, `tools/asm_rebuild.py`), `.bin`/`.s19`/`.hex` export, VBF v2.3 packing (`tools/vbf_pack.py`), Ghidra/compiler quirks, and patching recipes.
- `docs/sbl_and_integrity_trailers.md`: BCMii SBL selection (`BV6N-14C097-AC`, `call=0x1100`), Primary Bootloader ROM (`0xEC00..0xFFFF`) vtable `0xFEC8` delegation, and `0x00FFABF0` / `0x00FCBFF8` trailer analysis.
- `docs/fixed_upper_flash_re.md` & `src/`: Human-readable C99 reconstruction of `disasm/decompiled_fixed.c` (OSEK/VDX OS + ORTI trace, CodeWarrior HCS12X runtime library, 81 Cat-1 ISR wrappers, Volcano XGATE CAN engine, and verified `MMCCTL1=0x0F` / `0x0015=PPAGE` memory-map corrections).
- `docs/feature_map.md` & `disasm/function_map.json`: Main entry-point call tree (`app_main` `D6:93A6` -> `StartOS` -> Task 1 `D6:92C3` / Task 2 `D6:9320`), classification of all `3,305` functions, and `tools/ghidra_scripts/ApplyFunctionNames.java` (applied to `ghidra_proj/BCMii_BV6N_14C094_AS`).
- `docs/body_app_features.md` & `tools/body_app_features.py`: Instruction-verified feature map and renamed functions for all `75` `body_app` modules + Task 2 ASIL safety partition (`734` functions), `0xED06..0xEDE3` CCC mirror, `FD:45B6` `AppCmd -> HwOut -> DTC` pin map, and `FLASH_PF4_9300` `331`-DID / `246`-DTC tables.
- `docs/cruise_control_re.md`: Verified static reverse engineering of Cruise Control, ASL, ACC, FCW, CMbB & City Safety (`0xED18`/`0xEDE1`/`0xED61`/`0xED62`/`0xEDC1`, `M60` SWM LIN <-> HS `0x030` bridge, `M69`/`M66`/`M27`/`M68` ADAS supervision, `14C095` calibrations, verified DIDs `0x408A`/`0x408B`/`0x40A6`/`0xD703`, DTCs `U0104:00`/`U0405:81`/`U0433:68`/`U2107:53`/`U2108:48/:53`/`B112B:07/:87/:83`, Volcano HS->MS gateway routes, verified PCM `BV61-14C204-NK`/`SP` <-> BCMii HS-CAN contracts including `popcount <= 1` on `0x030` `CcButtnStat`, and `patches/cc_clutch_auto_resume_14c094.asm` @ `D2:8000` / RAM `0x7900..0x7903` + `tools/test_cc_clutch_auto_resume.py`).
