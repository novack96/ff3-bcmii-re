# Workspace Instructions: Ford Focus MK3 (MY2012) BCMii Reverse Engineering

## 1. VBF File Inventory & ECU Identification

Always inspect VBF ASCII headers (`sw_part_number`, `sw_part_type`, `ecu_address`, `erase`) before disassembling:

- **BCMii / CEM (`ecu_address = 0x726`, CAN_HS)**:
  - `vbf/BV6N-14C094-AS.VBF` (`sw_part_type = EXE`): BCMii Application firmware (48 blocks, 679,069 bytes, `file_checksum = 0x1AE71F03`). Hardware part string: `DS-BV6N-14A073-BE`.
  - `vbf/BV6N-14C095-AS.VBF` (`sw_part_type = DATA`): BCMii Local Configuration data at `0x00FCB000`–`0x00FCBFF9` (3 blocks, 2,567 bytes, `file_checksum = 0x791068CA`).
  - `vbf/BV6N-14C097-AC.vbf` (`sw_part_type = SBL`, `call = 0x00001100`): BCMii Secondary Bootloader (latest revision; 5 blocks, 7,448 bytes in RAM `0x1000..0x2DE3`, `file_checksum = 0xFA682489`; `BV6N-14C097-AB.vbf` is earlier revision). Delegates UDS `0x31`/`0x34`/`0x36`/`0x37` to Primary Bootloader ROM (`0xEC00..0xFFFF`) via vtable `0xFEC8` (`LDY 0x113F`).
  - `vbf/BV6N-14C403-BA.vbf` (`sw_part_type = SIGCFG`): BCMii Signal Configuration (5 blocks, 64,962 bytes across `PPAGE 0xE0, 0xF0..0xF3`, `file_checksum = 0xAF2B7D1C`).
- **PCM (`ecu_address = 0x7E0`) — Not BCMii**:
  - `vbf/BV61-14C204-NK.vbf` and `vbf/BV61-14C204-SP.vbf` are PCM (Engine ECU) executables (`0x80020000` / `0xA0300000`). Do not treat them as BCMii firmware.

## 2. MCU Architecture & Memory Map Rules

- **Confirmed MCU**: Freescale/NXP **MC9S12XEP768** (**16-bit HCS12X** core + **XGATE** RISC coprocessor). It is **not** PowerPC-VLE on MY2012 Focus MK3 `BV6N-14C094-*`.
- **VBF Block Checksums**:
  - Per-block trailer (2-byte big-endian): **CRC-16/CCITT-FALSE** (`poly = 0x1021`, `init = 0xFFFF`, `xorout = 0x0000`) over block payload bytes only.
  - Header `file_checksum`: standard **IEEE CRC-32** over all raw bytes immediately after the VBF header's closing `}`.
- **Ghidra `HCS-12X:BE:24:default` Address Translation** (verified against `/opt/ghidra/Ghidra/Processors/HCS12/data/languages/HCS_HC12.sinc`):
  - VBF encodes flash addresses as `(PPAGE << 16) | 0x8000` (with 16 KB page windows).
  - Ghidra's 24-bit `RAM` space maps flash linearly as:
    `GhidraAddr = 0x400000 | (PPAGE << 14) | (VBF_Addr & 0x3FFF)`
  - **Fixed Banks & Runtime `MMCCTL1 = 0x0F` Remap** (MC9S12XEP768):
    - `PPAGE 0xFD` (`0x00FD8000` -> `0x7F4000..0x7F7FFF`): mapped by Ghidra (`ROMHM=0`) at `0x4000..0x7FFF`, **but** `Reset_Entry` sets `MMCCTL1` (`0x0013`) = `0x0F` (`RAMHM=1, ROMHM=1`), remapping CPU local `0x4000..0x7FFF` to **internal RAM `0x0FC000..0x0FFFFF`** at runtime (OSEK RAM `0x6D38..0x7142`, shared XGATE RAM `0x7C00..0x7C3D`). `PPAGE 0xFD` flash routines are invoked via paged `CALL 0x8xxx, 0xFD`.
    - `PPAGE 0xFF` (`0x00FF8000` -> `0x7FC000..0x7FFFFF`) = CPU logical `0xC000..0xFFFF` (`isPpage_FF` in `HCS_HC12.sinc`).
    - On MC9S12XE, **`0x0015` is `PPAGE`** (not `DIRECT`; `DIRECT` is `0x0011` and stays `0x00`).
  - **Application vs. Bootloader Boundary**:
    - Application `0xFF` erase ends at `0x00FFAC00` (`0x7FEBFB` / logical `0xEBFF`).
    - Bootloader owns `0xEC00..0xFFFF` (`0x7FEC00..0x7FFFFF`) and redirects 99 interrupt/reset vectors to the 5-byte-stride `JMP` trampoline table at `0xC000..0xC1EE` (`0x7FC000..0x7FC1EE`).
  - **Entry Points**:
    - `Reset_Entry` = `0x7FC24E` (`FF:C24E`) -> `Reset_Init_Main` = `0x7FC258` (`FF:C258`) -> `_Startup_CopyDown` = `0x7FC1F0` (`FF:C1F0`) -> `CALL 0x93A6, 0xD6` (`0x7593A6` / `D6:93A6`).
  - **XGATE Code**:
    - `0x00E18400..0x00E18936` (`0x784400..0x784936` in `PPAGE 0xE1`) requires `XGATE = 1` in Ghidra `ProgramContext`.

## 3. Tooling & Disassembly Workflow

- System default `java` is JDK 8, but Ghidra 12.2-1 (`/opt/ghidra`) requires **JDK 25+**: always pass `JAVA_HOME=/usr/lib/jvm/java-27-openjdk`.
- Coalesce adjacent VBF blocks on the same page before loading into Ghidra (e.g., `0x00FF8000` + `0x00FF8020` split a 5-byte trampoline at `0xC01E`).
- Use `tools/vbf_unpack.py` to verify/unpack VBFs and generate `extracted/ghidra_blocks.tsv`.
- Use `tools/ghidra_scripts/BcmVbfAnalyzeAndExport.java` with `/usr/bin/ghidra-analyzeHeadless` to rebuild `ghidra_proj/` and regenerate `disasm/`.
- Use `tools/annotate_asm.py` to idempotently add per-function feature description banners (`Symbol`/`Feature`/`Anchors` from `disasm/function_map.json`), concise inline instruction comments (HCS12X + XGATE, with resolved callees, MC9S12XEP768 MMIO registers, `0xED06..0xEDE3` CCC bytes, `AppCmd 0x1107..0x114F` outputs, and global dataflow bus signals), and per-function side-effect summaries (registers modified, stack changes, external calls) to `disasm/*.asm` and `disasm/pages/*.asm` while preserving bit-exact `tools/asm_rebuild.py` compatibility. Use `tools/ghidra_scripts/ApplyFeatureAnnotations.java` to apply the matching multi-line function plate comments (`3,301` functions) and codepart EOL comments (`1,866` sites across `732` `body_app` functions) directly to `ghidra_proj/BCMii_BV6N_14C094_AS`.
- Use `tools/hcs12x_asm.py`, `tools/asm_rebuild.py`, and `tools/vbf_pack.py` to reassemble `disasm/` (with optional `--patch` overlays or inline `--`/`??` edits) back into `.bin` / `.s19` / `.hex` and pack verified VBF v2.3 files:
  - Never sort VBF blocks by address when packing: block #47 (`0x00FF8000`, 32 bytes) is intentionally last as the ECU flash-commit marker.
  - Preserve `header.txt` raw bytes (mixed `\r\n` and `\n` line endings) when patching `file_checksum`.
  - Beware ECU-side integrity trailers (`0x00FFABF0..0x00FFABFB` 12 bytes in `14C094`, `0x00FCBFF8..0x00FCBFF9` `0xCBBA` in `14C095`) before flashing modified images onto a live module.
- **Code-Cave Patching (`patches/`)**: `PPAGE 0xD0..0xD3` (`blk 0..3`, `0x740000..0x74FFFF`, `0x3F`-filled) are unused flash blocks suitable for `--patch` overlays invoked via 4-byte `CALL <addr16>, <ppage>` hooks (`CALL` pushes 3 bytes, shifting caller `k, SP` to `k+3, SP`). Always build patched VBFs to a separate output path and diff blocks against `extracted/BV6N-14C094-AS/blocks/`. Existing patches: `patches/auto_rear_wiper_follow_front.asm` (`D3:8000`), `patches/comfort_turn_signal_count_14c095.asm`, `patches/comfort_turn_signal_count_14c094.asm` (`DD:917D`), `patches/cc_clutch_auto_resume_14c094.asm` (`E8:BB06` -> `D2:8000`, RAM `0x7900..0x7903`, verified by `tools/test_cc_clutch_auto_resume.py`).
- **REA MCP Boundary**: REA's `open_binary` does not support HCS12X paged VBFs (and its Ghidra provider requires JDK 25+ at MCP server startup); use `disasm/`, Ghidra headless (`JAVA_HOME=/usr/lib/jvm/java-27-openjdk`), and `tools/asm_rebuild.py --patch` directly for BCMii analysis and patching.
- Consult the workspace reverse-engineering docs and skill before starting deeper subsystem work:
  - `docs/bcm_memory_map.md`: VBF triage, full flash memory map, and summary metrics (`164,112` instructions, `3,303` functions).
  - `docs/boot_and_vectors.md`: Bootloader boundary, 99-entry trampoline table mapped to MC9S12XEP768 hardware vectors (`SWI` RTOS context switch at `0x7FD653`), `Reset_Entry` -> `main()` (`D6:93A6`), and complete 48 KB RAM layout from `_Startup_CopyDown`.
  - `docs/xgate_and_config.md`: XGATE init (`EA:9DDE` routing CAN0/1/2 RX/TX, PIT, ATD to XGATE), `E1:8400` XGATE disassembly, hardware peripheral map, `BV6N-14C095-AS` `GPAGE=0x7F` accessors, and `PPAGE 0xF4` far pointer tables.
  - `docs/rebuild_and_vbf_packing.md`: Reassembly (`tools/hcs12x_asm.py`, `tools/asm_rebuild.py`), `.bin`/`.s19`/`.hex` generation, VBF v2.3 packing (`tools/vbf_pack.py`), Ghidra export quirks, and patching workflows.
  - `docs/sbl_and_integrity_trailers.md`: BCMii SBL identification (`BV6N-14C097-AC`, `call=0x1100`), PBL ROM vtable `0xFEC8` delegation, and integrity trailer verdict (`0x00FFABF0` / `0x00FCBFF8`).
  - `docs/fixed_upper_flash_re.md` & `src/`: Human-readable C99 reconstruction of all 159 functions in `disasm/decompiled_fixed.c` (Startup, OSEK/VDX OS + 8 recovered APIs, 61 CodeWarrior HCS12X runtime helpers, 81 Cat-1 ISR wrappers, and 5 Volcano CAN XGATE functions), plus the top-down Depth 0–4 application backbone (`55` functions across `src/bcm_hw_init.c`, `src/bcm_scheduler_task1.c`, `src/bcm_task2_safety.c`, and `src/bcm_app_com_dispatch.c`, exported via `tools/ghidra_scripts/ExportDecompiledByList.java` into `disasm/decompiled_backbone/`).
  - `docs/call_graph_hierarchy.md` & `disasm/call_graph.json`: Top-down call graph hierarchy (`1,168` functions reachable from `app_main` `D6:93A6` across Depth 0–9, generated by `tools/build_call_graph.py`) and parallel delegation workstreams for C99 reconstruction.
  - `docs/can_comms_and_signals.md` & `src/bcm_can_*.c` / `src/bcm_com_*.c`: HSCAN (`MSCAN1` 500 kbps) / MSCAN (`MSCAN0` 125 kbps) / ICAN (`MSCAN2` 125 kbps) comms & signal stack (`72` functions across `src/bcm_can_hal.c`, `src/bcm_com_nm.c`, `src/bcm_com_signals.c`, `src/bcm_can_supervision.c`, exported into `disasm/decompiled_comms/`).
  - `docs/structs_and_ghidra_types.md` & `src/bcm_structs.h`: Consolidated catalog of all `37` role-named BCMii structs in `src/bcm_structs.h` (included by `src/bcm_fixed_upper.h`, with `25` `BCM_STATIC_ASSERT` checks), cast-minimization audit (`872 -> 34` across the 8 refactored `.c` files), and Ghidra type/decompiler scripts (`tools/ghidra_scripts/ApplyBcmStructs.java` & `ExportDecompiledByList.java`).
  - `docs/feature_map.md` & `disasm/function_map.json`: Main entry-point trace (`app_main` `D6:93A6` -> `StartOS` -> Task 1 `D6:92C3` / Task 2 `D6:9320` -> `E8:B851..BB3C` & `FD:93D2..94C3`), classification/renaming of all `3,305` functions (`3,301` applied in Ghidra via `tools/ghidra_scripts/ApplyFunctionNames.java`), built with `tools/func_fingerprint.py`, `tools/body_app_features.py`, and `tools/build_function_map.py`.
  - `docs/body_app_features.md` & `tools/body_app_features.py`: Deep instruction-level feature identification and renaming for all `75` `body_app` modules + Task 2 ASIL safety partition (`734` functions: Wipers/Washers/Rain, Manual A/C & PTC, Heated Glass/FFH, Exterior/Interior Lighting, Central Locking/Alarm/Horn, PATS/ESCL/MyKey, Power/Vehicle Mode, BMS/Smart Charging/Start-Stop, CAN Supervision/RTC/Speed), including `0xED06..0xEDE3` Central Car Configuration (CCC) mirror, `FD:45B6` `AppCmd -> HwOut -> ISO 14229 DTC` hardware pin map, and `FLASH_PF4_9300` `331`-DID / `246`-DTC tables (`E7:A497` corrected from `diag_boot_rom_bridge` to `ign_sw_arb_tick`).
  - `docs/cruise_control_re.md`: Verified static reverse engineering of Cruise Control, ASL, ACC, FCW, CMbB & City Safety in `BV6N-14C094-AS` — CCC bytes (`0xED18` `#23`, `0xEDE1` `#224`, `0xED61` `#96`, `0xED62` `#97` FCW, `0xEDC1` `#192`), `M60` (`E2:9B6B`/`E2:9E9E`) SWM LIN (`PID 0x32`/`0xA3`) <-> HS-CAN (`0x030`) bridge (`0x123A`/`0x12FF`/`0x132F`/`0x13BA`/`0x1334`/`0x13BB`, `14C095` `0x30F4..0x30F7`), `M69`/`M66`/`M27`/`M68` ADAS supervision (`0x5C33..0x5CB4`, `0x6767..0x6788`, `14C095` `0x302D..0x30B7`), verified DIDs (`0x408A`, `0x408B`, `0x40A6`, `0xD703`), DTCs (`U0104:00`, `U0405:81`, `U0433:68`, `U2107:53`, `U2108:48/:53`, `B112B:07/:87/:83`), Volcano HS->MS gateway routes (`0x7C:52C0..697C`), verified PCM (`BV61-14C204-NK`/`SP`) <-> BCMii HS-CAN contracts (`0x138` `0x1414`, `0x060` `0x25F1 & 0x07`, `0x200` `0x259D & 0x0E`, `0x030` `b5=0x0020` `RES` / `b6=0x0040` / `popcount <= 1`), MPU-verified `D2:8000` / `0x7900..0x7903`, and `patches/cc_clutch_auto_resume_14c094.asm` + `tools/test_cc_clutch_auto_resume.py`.
  - `.agents/skills/ford-bcm-vbf-re/SKILL.md`: Step-by-step VBF/HCS12X reverse-engineering and rebuild workflow.

## 4. Workflow & Delegation Preferences

- **Document Gained Knowledge First**: Whenever a session uncovers new firmware behavior, memory-map details, compiler/ISA quirks, or tooling workflows, persist them in `docs/` and keep `AGENTS.md` and `.agents/skills/ford-bcm-vbf-re/SKILL.md` indexed.
- **Delegate Simpler Tasks to Cheaper Models**: Offload bounded, lower-complexity subtasks (read-only codebase/disassembly surveys, focused script implementation, and verification runs) to cheaper subagent models (`flash_lite` or `flash`) whenever possible, reserving the primary model for architecture, complex analysis, and final verification.

