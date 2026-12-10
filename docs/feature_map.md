# BCMii Software Entry Point & Function Classification Map (`BV6N-14C094-AS`)

> **Evidence Rubric** (per `.agents/skills/ford-bcm-vbf-re/SKILL.md`): Every architectural and subsystem deduction below is labeled **`CONFIRMED`** (directly backed by disassembly instructions/addresses), **`INFERRED`** (structural/call-graph classification pending per-function deep dive), or **`UNKNOWN`** (not yet established; required evidence stated explicitly).

## 1. Main Software Entry Point & Execution Architecture (`CONFIRMED`)

Directly verified from `disasm/fixed_FF_C000.asm`, `disasm/pages/page_D6.asm`, `disasm/pages/page_D8.asm`, `disasm/pages/page_E8.asm`, `disasm/pages/page_EA.asm`, `disasm/pages/page_EB.asm`, and `disasm/pages/page_FD.asm`:

```
Reset_Entry (FF:C24E / 0x7FC24E)          [LDAA #0xf; STAA 0x13 (MMCCTL1); CLR 0x3ffe]
  └─> Reset_Init_Main (FF:C258)           [LDS #0x1100; MOVB #0xf9, 0x16 (RPAGE)]
        ├─> _Startup_CopyDown (FF:C1F0)   [8 BSS zero regions + 72 CopyDown records from D4:9986]
        └─> app_main (D6:93A6 / 0x7593A6) [CALL 0x93a6, 0xd6 @ FF:C25F — MAIN C ENTRY POINT]
              ├─> hw_init_early (EB:A192) [CALL 0xa192, 0xeb @ D6:93A6; IRQCR=0x80, CRG/PLL, MPU init EA:9E5F, CLI]
              └─> StartOS (FF:D721)       [JSR 0xd721 @ D6:93AB; OSEK/VDX OS init, INT_CFDATA, ECT tick, autostart Task 1]
                    ├─> Task 0 (Idle)     : os_idle_hook (D6:92BE) -> INCW 0x451E
                    ├─> Task 1 (Extended) : task1_extended_10ms (D6:92C3) [WaitEvent(1) loop]
                    │     ├─> SetRelAlarm(1, 1, 0)         -> triggers Task 2
                    │     ├─> GetResource(1) -> task1_snapshot_out (EA:A05C) -> ReleaseResource(1)
                    │     ├─> sched_main_timeslice (D6:8C59) [11-slot time-slice + power mode 0x36AB]
                    │     │     ├─> sched_app_modules_init (E8:B851)     [75 app module Init() calls]
                    │     │     ├─> sched_app_slot_0..8 (E8:BA14..BB3C)  [74 periodic app entries]
                    │     │     ├─> sched_hal_slot_0..2 (E8:AF7E..B063)  [HAL periodic slots]
                    │     │     ├─> sched_com_init / tick (FD:93D2/9417) [Comms/Signal/Diag init+tick]
                    │     │     └─> sched_com_slot_0..6 (FD:9499..94C3)  [F6/F8 periodic slots]
                    │     └─> bist_task1_dispatcher (D6:A165)            [Periodic CPU/RAM/Flash BIST]
                    └─> Task 2 (Basic)    : task2_basic_fast (D6:9320)   [Non-preemptive, MPU off/on]
                          ├─> GetResource(1) -> task2_snapshot_in (D8:8000) -> ReleaseResource(1)
                          ├─> safety_task2_main (D8:80DA)                [ASIL safety monitor, RAM march, ESCL/PATS gate]
                          └─> TerminateTask (FF:D802)
```

*(Note — `CONFIRMED`: `D6:92C3` and `D6:9320` were left as `.byte` by Ghidra because they are invoked exclusively via the 3-byte far pointer table `osTaskEntryTable` at `0xFF:CC13`.)*

---

## 2. Function Classification & Rename Map (`3,305` Functions)

All `3,303` Ghidra-discovered functions in [functions.json](../disasm/functions.json) plus the `2` recovered OSEK task bodies (`D6:92C3`, `D6:9320`) have been fingerprinted, classified, and assigned unique searchable names in [function_map.json](../disasm/function_map.json) (summary in [function_map_summary.json](../disasm/function_map_summary.json)).

### Confidence Tiers
- **`CONFIRMED` (`verified`: `678`)**: Directly confirmed from disassembly/reconstruction (`src/` fixed-flash + XGATE, verified anchors, 46 Cat-1 ISR bodies in `PPAGE 0xEB`, and `401` instruction-verified `body_app` feature anchors in [body_app_features.md](body_app_features.md)).
- **`INFERRED` (`observed`: `948`)**: Backed by static call-graph or opcode evidence (`321` `body_app` module helpers, `28` `FD:93D2..94C3` comms entries, `46` direct hardware I/O drivers, `407` pure RAM accessors, `57` sleep/wakeup routines, `36` ISR helpers, `29` thunks, `23` stubs, `18` high-fan-in utilities). **To confirm**: inspect each helper's caller arguments and dataflow inside its parent module.
- **`INFERRED` / `UNKNOWN` (`inferred`: `1,679`)**: Coarse page-cluster subsystem + structural opcode suffix (`_sm` switch state machine, `_math` float-heavy, `_cfg` `GPAGE=0x7F` config reader, `_tbl` `GPAGE=0x7D` far table reader, `_fn` general). Exact domain role of individual functions in this tier is **`UNKNOWN`** until per-function disassembly and call-graph tracing is performed.

### Page & Subsystem Map

| Flash Pages | Functions | Status | Primary Subsystem(s) | Key Anchors / Roles & Verification Boundary |
| :--- | ---: | :---: | :--- | :--- |
| `PPAGE 0xFF` | 158 | `CONFIRMED` | `startup`, `os`, `rt`, `isr` | `Reset_Entry` (`FF:C24E`), `_Startup_CopyDown` (`FF:C1F0`), OSEK/VDX OS (`StartOS` `FF:D721`, `osTickISR`, `osSwiDispatchISR` `FF:D653`), 61 CodeWarrior runtime helpers, 81 Cat-1 ISR wrappers (see `src/`) |
| `PPAGE 0xD4`–`0xD6` | 149 | `CONFIRMED` (core) / `INFERRED` (utilities) | `entry`, `os`, `sched`, `bist`, `sys_core`, `com_diag` | `app_main` (`D6:93A6`), `task1_extended_10ms` (`D6:92C3`), `task2_basic_fast` (`D6:9320`), `sched_main_timeslice` (`D6:8C59`), `bist_task1_dispatcher` (`D6:A165`), `lib_crc16_table` (`D6:93AF`), copy-down data (`D4:9986..B37D`). Exact cipher primitive in `D5:8000` is `UNKNOWN` pending full S-box/round decompilation. |
| `PPAGE 0xD7`–`0xE7` | 734 | `CONFIRMED` (60 modules + Task 2) / `INFERRED` (15 utility modules & 321 helpers) | `body_app` (+ `xgate` at `E1:8400..8936`) | All `75` body-control feature modules initialized by `E8:B851` and ticked by `E8:BA14..BB3C` + Task 2 ASIL safety partition (`safety_task2_main` `D8:80DA`): Wipers/Washers/Rain, Manual A/C & PTC, Heated Glass/FFH, Exterior/Interior Lighting, Central Locking/Alarm/Horn, PATS/ESCL/MyKey, Power/Vehicle Mode (`pwr_mode_tick` `E7:BE1D`, `ign_sw_arb_tick` `E7:A497`, `veh_mode_tick` `E8:BDEB`), BMS/Smart Charging/Start-Stop, CAN Supervision/RTC/Speed (see [body_app_features.md](body_app_features.md)) |
| `PPAGE 0xE8`–`0xEB` | 482 | `CONFIRMED` (dispatchers/ISRs/init) / `INFERRED` (MCAL sub-helpers) | `hal_mcal`, `com_hal`, `isr`, `power`, `sched` | App/HAL dispatchers (`E8:AF7E..BB3C`), CAN/LIN callbacks (`E8:8812`, `E8:8DE7`, `E8:94F7`), XGATE ADC (`E8:9CA8`), MCAL drivers (`EA` ECT/MPU/XGATE/SCI, `EB` CRG/PIT/Flash/GPIO), `hw_init_early` (`EB:A192`), `power_enter_sleep`/`wakeup` (`EB:A1EC`/`A24A`), 46 Cat-1 ISR bodies (`EB:A29C..A652`) |
| `PPAGE 0xEC`–`0xEF` | 520 | `INFERRED` | `diag_com`, `diag_uds` | Diagnostic / communications / network management stack (`EE:B597` calls Bootloader ROM `0xED34`; tightly coupled `EC->ED->EE<->EF->F5`; `EE`/`EF` ISO 14229 DTC monitors). **To confirm individual functions**: trace UDS service dispatch tables and `FLASH_PF4_9300` DTC handlers. |
| `PPAGE 0xF4` | 1 | `CONFIRMED` | `nvm_cfg` | 24-bit far pointer & calibration tables (`0x7D0000..0x7D3FFF`, read via `GPAGE=0x7D`), including `FLASH_PF4_9300` `331`-DID (`0x00DC..0x0371`) and `246`-DTC (`0x1039..0x18FA`) tables |
| `PPAGE 0xF5`–`0xF8` | 593 | `INFERRED` | `com_sig` | Tightly coupled signal/COM/event processing engine (`F6<->F7<->F8` 561 cross-calls; `F6:B40E` 312 callers, `F8:B888`/`F8:B736`/`F6:B428` ~156 callers; ticked by `FD:9499..94C3`). **To confirm individual functions**: correlate against `BV6N-14C403-BA.vbf` (`SIGCFG`) signal routing tables. |
| `PPAGE 0xF9`–`0xFC` | 594 | `INFERRED` | `com_cfg`, `nvm_cfg` | Configuration-backed signal/NVM/parameter routines (`GPAGE=0x7F` readers of `BV6N-14C095-AS` at `FC:B000..BFF9` and `GPAGE=0x7D` readers of `F4` tables; `FA:8015` UDS `0x22` DID dispatcher is `CONFIRMED`). **To confirm individual functions**: map each `GPAGE=0x7F`/`0x7D` offset to its consuming `body_app` or UDS service. |
| `PPAGE 0xFD` | 91 | `CONFIRMED` (dispatchers/bridge) / `INFERRED` (utilities) | `mw_util`, `sched`, `lib` | `sched_com_init`/`tick`/`slot_0..6` (`FD:93D2..94C3`), `FD:45B6` (`AppCmd -> HwOut` + UDS `0x2F` IOControl bridge), `lib_memset_far` (`FD:821A`), shared `GPAGE=0x7D` utilities |

---

## 3. Tooling & Applying Renames / Feature Annotations in Ghidra

- Regenerate fingerprints: `python3 tools/func_fingerprint.py`
- Regenerate rename map: `python3 tools/build_function_map.py`
- Annotate `.asm` listings idempotently (feature banners + inline instruction/CCC/AppCmd/bus comments + side-effect summaries):
  `python3 tools/annotate_asm.py disasm/BV6N-14C094-AS_full.asm disasm/fixed_FF_C000.asm disasm/sbl_BV6N-14C097-AC.asm disasm/pages/*.asm`
- Apply all renames, multi-line feature plate comments, and codepart EOL comments into `ghidra_proj/BCMii_BV6N_14C094_AS`:
  ```bash
  JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
    ./ghidra_proj BCMii_BV6N_14C094_AS \
    -process FLASH_PFF_8000.bin -noanalysis \
    -scriptPath ./tools/ghidra_scripts \
    -postScript ApplyFeatureAnnotations.java ./disasm/function_map.json
  ```
