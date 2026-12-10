# Ford Focus MK3 (MY2012) BCMii Firmware Analysis (`BV6N-14C094-AS` / `BV6N-14C095-AS`)

## 1. VBF Triage Summary

| File | Part Number | Type | ECU Addr | Size (Payload) | CRC-32 (`file_checksum`) | Role |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [BV6N-14C094-AS.VBF](../vbf/BV6N-14C094-AS.VBF) | `BV6N-14C094-AS` | `EXE` | `0x726` | 679,069 B (48 blocks) | `0x1AE71F03` (PASS) | **BCMii Application Firmware** |
| [BV6N-14C095-AS.VBF](../vbf/BV6N-14C095-AS.VBF) | `BV6N-14C095-AS` | `DATA` | `0x726` | 2,567 B (3 blocks) | `0x791068CA` (PASS) | **BCMii Local Configuration** |
| [BV61-14C204-NK.vbf](../vbf/BV61-14C204-NK.vbf) | `BV61-14C204-NK` | `EXE` | `0x7E0` | 2,676,141 B (5 blocks) | `0x77C1D28A` | PCM (Engine ECU) — excluded |
| [BV61-14C204-SP.vbf](../vbf/BV61-14C204-SP.vbf) | `BV61-14C204-SP` | `EXE` | `0x7E0` | 2,680,037 B (5 blocks) | `0xF6DA2B94` | PCM (Engine ECU) — excluded |

- **Hardware Assembly String** (at `0x00FF8BE0` / `0x7FCBE0` / `FF:CBE0`): `DS-BV6N-14A073-BE`
- **Software Part String** (at `0x00F68000` / `0x7D8000` / `F6:8000`): `BV6N-14C094-AS` (and `BV6N-14C095-AS` at `0x00FCB000` / `0x7F3000` / `FC:B000`)

---

## 2. Confirmed MCU Architecture & Memory Addressing

- **Target MCU**: Freescale/NXP **MC9S12XEP768** (16-bit **HCS12X** core + **XGATE** RISC coprocessor) — **not** PowerPC-VLE.
- **VBF Block Addressing**: `(PPAGE << 16) | 0x8000` (24-bit paged convention).
- **MC9S12XEP768 Global / Ghidra `HCS-12X:BE:24:default` Mapping**:
  $$\text{GhidraAddr} = \texttt{0x400000} \mid (\text{PPAGE} \ll 14) \mid (\text{VBF\_Addr} \ \& \ \texttt{0x3FFF})$$

| Region | VBF Address Range | `PPAGE` | Ghidra Address Range | CPU Logical Window | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unused / `0x3F` Padding | `0x00D08000`–`0x00D3BFFF` | `0xD0`–`0xD3` | `0x740000`–`0x74FFFF` | `0x8000`–`0xBFFF` | Filled with `0x3F` (`SWI`) |
| Paged Flash (Code & Data) | `0x00D48000`–`0x00DFBFFF` | `0xD4`–`0xDF` | `0x750000`–`0x77FFFF` | `0x8000`–`0xBFFF` | Application paged code (`main` at `D6:93A6`) |
| Paged Flash (`PPAGE 0xE0`) | `0x00E08000`–`0x00E087FF` | `0xE0` | `0x780000`–`0x7807FF` | `0x8000`–`0x87FF` | `0x00E0A000` (`8 KB`) is erased-only (no data block) |
| **XGATE Coprocessor Image** | `0x00E18400`–`0x00E18936` | `0xE1` | `0x784400`–`0x784936` | `0x8400`–`0x8936` | Decodes cleanly with `XGATE=1` (`STW R6,(R0,-R7)` / `JAL R6`) |
| Paged Flash (`PPAGE 0xE1`+) | `0x00E18A00`–`0x00EFBFFF` | `0xE1`–`0xEF` | `0x784A00`–`0x7BFFFF` | `0x8000`–`0xBFFF` | Application paged code & data |
| Unflashed / Reserved | `0x00F08000`–`0x00F3BFFF` | `0xF0`–`0xF3` | `0x7C0000`–`0x7CFFFF` | `0x8000`–`0xBFFF` | Not in VBF `erase` list |
| Far Pointer & Calib Tables | `0x00F48000`–`0x00F4BFFF` | `0xF4` | `0x7D0000`–`0x7D3FFF` | `0x8000`–`0xBFFF` | 24-bit paged pointer tables (`0xE9:B7FF`, `0xE8:82BE`, etc.) |
| Paged Flash (`PPAGE 0xF5`–`0xFC`) | `0x00F58000`–`0x00FCAFFF` | `0xF5`–`0xFC` | `0x7D4000`–`0x7F2FFF` | `0x8000`–`0xBFFF` | Application code & data (`0xFC` stops at `0xAFFF`) |
| **Local Config (`14C095`)** | `0x00FCB000`–`0x00FCBFF9` | `0xFC` | `0x7F3000`–`0x7F3FF9` | `0xB000`–`0xBFF9` | Parameter / local configuration data from `BV6N-14C095-AS` |
| **Fixed Lower Flash** | `0x00FD8000`–`0x00FDBFFF` | `0xFD` | `0x7F4000`–`0x7F7FFF` | `0x4000`–`0x7FFF` | Unpaged fixed lower flash (91 functions, 5,414 instructions) |
| **Fixed Upper Flash (App)** | `0x00FF8000`–`0x00FFABFB` | `0xFF` | `0x7FC000`–`0x7FEBFB` | `0xC000`–`0xEBFB` | Vector trampoline table + `_Startup` + ISRs + bootloader-adjacent code |
| Bootloader Flash (Protected) | `0x00FFAC00`–`0x00FFBFFF` | `0xFF` | `0x7FEC00`–`0x7FFFFF` | `0xEC00`–`0xFFFF` | Untouched by Application VBF (`erase` ends at `0x00FFAC00`) |

---

## 3. Bootloader Boundary, Vector Trampoline & Startup Flow

1. **Interrupt / Reset Trampoline Table (`0x7FC000`–`0x7FC1EE` / `FF:C000`–`FF:C1EE`)**:
   - Consists of **99 × 5-byte entries** (`06 <addr16> 00 00` = `JMP $addr16` + 2 zero padding bytes).
   - Entries `0..2` (`0xC000`, `0xC005`, `0xC00A`) all jump to `Reset_Entry` at **`0x7FC24E` (`FF:C24E`)** (corresponding to hardware vectors `0xFFFE` Reset, `0xFFFC` Clock Monitor Reset, `0xFFFA` COP Failure Reset).
   - Full list exported in [vectors.json](../disasm/vectors.json).
2. **`Reset_Entry` (`0x7FC24E` / `FF:C24E`) -> `Reset_Init_Main` (`0x7FC258` / `FF:C258`)**:
   - Sets `MMCCTL1` (`0x0013`) = `0x0F`, clears `0x3FFE`, initializes `SP = 0x1100` (`LDS #0x1100`), sets `RPAGE = 0xF9`, and executes `CALL 0xC1F0, 0x00` (`_Startup_CopyDown` at `0x7FC1F0` / `FF:C1F0`).
   - `_Startup_CopyDown` reads the descriptor tables at `0x7FC26B` (`FF:C26B`: 8 BSS zero-fill descriptors) and `0x7FC270` (`FF:C270`: initialized RAM copy-down records) using `GPAGE`-indexed `GSTD`/`GSTAA` instructions.
   - Immediately after `_Startup_CopyDown` returns (`RTC`), `Reset_Init_Main` executes **`CALL 0x93A6, 0xD6`** (`0x7593A6` / `D6:93A6`), which calls **`EB:A192`** (`0x7AE192`) and **`FF:D721`** (`0x7FD721`).

---

## 4. Disassembly & Analysis Statistics

- **Total Disassembled Instructions**: `164,112` (`1,957` defined data items) across `BV6N-14C094-AS`
- **Discovered Functions**: `3,303` (exported in [functions.json](../disasm/functions.json))
- **High-Fan-In Common Utilities**:
  - `FUN_7db40e` (`F6:B40E`, 312 callers) — `GPAGE`-addressed bitflag setter
  - `FUN_7e3888` (`F8:B888`, 157 callers), `FUN_759c17` (`D6:9C17`, 156 callers), `FUN_7db428` (`F6:B428`, 156 callers), `FUN_7e3736` (`F8:B736`, 156 callers)
  - Fixed-flash helpers: `FUN_7fddce` (`FF:DDCE`, 129 callers), `FUN_7fde3e` (`FF:DE3E`, 97 callers), `FUN_7fddc3` (`FF:DDC3`, 90 callers), `FUN_7f421a` (`FD:421A`, 73 callers)
- **Observed S12X Peripheral Register Activity**:
  - Flash/FTM controller (`0x0100`–`0x011F`: `0x0106`, `0x010A`, `0x0119`, `0x011A`, `0x011D`)
  - Interrupt module (`0x0127`)
  - MSCAN controllers (`0x0140`–`0x01FF`: `0x0159`, `0x0180`, `0x0190`)
  - PIT Periodic Interrupt Timer (`0x0342`, `0x0345`)
  - Calls targeting Bootloader ROM space `0xED00`–`0xFFFF` (e.g., `0x7FED0B`, `0x7FED16`, `0x7FED34`) observed in `FUN_79e497` (`E7:A497`) and `FUN_7bb597` (`EE:B597`).

---

## 5. Generated Workspace Artifacts

- VBF unpacker & verifier: [vbf_unpack.py](../tools/vbf_unpack.py)
- Ghidra headless loader & exporter: [BcmVbfAnalyzeAndExport.java](../tools/ghidra_scripts/BcmVbfAnalyzeAndExport.java)
- Unpacked blocks, S19 & memory maps: [memory_map.json](../extracted/BV6N-14C094-AS/memory_map.json), [BV6N-14C094-AS_with_config.s19](../extracted/BV6N-14C094-AS_with_config.s19)
- Assembly & decompilation exports:
  - Fixed upper flash (`0xFF`): [fixed_FF_C000.asm](../disasm/fixed_FF_C000.asm)
  - Per-page listings (`0xD4`–`0xFF`): `disasm/pages/page_*.asm`
  - Full combined listing: [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm)
  - Decompiled C (fixed upper flash & XGATE): [decompiled_fixed.c](../disasm/decompiled_fixed.c)
  - Vector/function/string tables: [vectors.json](../disasm/vectors.json), [functions.json](../disasm/functions.json), [strings.json](../disasm/strings.json)
