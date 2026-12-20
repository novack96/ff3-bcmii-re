# BCMii HSCAN / MSCAN / ICAN Comms & Signal Architecture (`BV6N-14C094-AS`)

> Reconstructed from `disasm/decompiled_comms/` (72 functions exported via `ExportDecompiledByList.java`), cross-checked against `disasm/pages/page_*.asm`, `FLASH_PF4_9300`, and `BV6N-14C403-BA` (`SIGCFG`, `GPAGE=0x7C`).

## 1. Hardware Controller ↔ Vehicle Bus Mapping

Verified from MSCAN initialization (`E8:897F..E8:89A8`, `CANCTL1=0x80` selecting `6 MHz OSCCLK`), `SIGCFG` `bus_cfg` descriptors, and RX/TX frame tables:

| Hardware Peripheral | Volcano Network | `SIGCFG` `bus_cfg` | `CANBTR0` / `CANBTR1` | Bit Rate (`CONFIRMED`) | Vehicle Bus & Role |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`MSCAN1` (`0x0180`)** | `net[0]` (`0x7D:0000`) | `0x7C:4D40` | `0x80` / `0x27` (`BRP=1, 12 Tq`) | **500 kbps** | **HSCAN** (`CONFIRMED`): 49 RX IDs (`0x010..0x455`, physical UDS `0x726`, OBD `0x7DF`), powertrain/chassis/body HS signals |
| **`MSCAN0` (`0x0140`)** | `net[6]` (`0x7D:019E`) | `0x7C:4DE8` | `0x85` / `0x23` (`BRP=6, 8 Tq`) | **125 kbps** | **MSCAN** (`INFERRED` name / `CONFIRMED` baud): 41 TX frames (`0x040` PATS, `0x080`, `0x360`, `0x400` CCC, `0x501`/`0x581` NM, `0x72E` UDS TX, `0x7CC`/`0x7CE`) + 31 RX IDs |
| **`MSCAN2` (`0x01C0`)** | `net[7]` (`0x7D:01E3`) | `0x7C:4E2C` | `0x85` / `0x23` (`BRP=6, 8 Tq`) | **125 kbps** | **ICAN** (`INFERRED` name / `CONFIRMED` baud): Secondary bus, Mode `0x2E` TX (`0x120`, `0x370`, `0x400`, `0x405`, `0x501`, `0x581`, `0x7C4`/`0x7C6`, `0x7DF`) + 4 RX IDs (`0x090`, `0x200`, `0x7CC`, `0x7CE`) |

*(Note: No ASCII `"HSCAN"`/`"MSCAN"`/`"ICAN"` strings exist in the binary; `MSCAN1 = 500 kbps HSCAN` is `CONFIRMED` via `CAN_HS` `0x726`/`0x7DF` and 4× baud ratio, while the `"MSCAN"` vs `"ICAN"` label split between `MSCAN0` and `MSCAN2` is `INFERRED` from frame volume and diagnostic bus routing in `ED:9A90`.)*

---

## 2. Reconstructed C99 Modules (`src/`, 72 Functions)

All 4 files compile cleanly with `gcc -fsyntax-only -Wall -Wextra -std=c99 -Isrc`:

| Module | Functions | Scope & Key Findings |
| :--- | ---: | :--- |
| [src/bcm_can_hal.c](../src/bcm_can_hal.c) | 24 | 10 S12X Cat-1 CAN/XGATE ISRs (`isrb_xgate_swt3..6`, `isrb_can0..2_error`/`wakeup` in `PPAGE 0xEB`) + 14 `PPAGE 0xE9` Volcano CAN HAL routines: `com_e9_fn_E9_8000` (all **282** TX signal packing ops `0x130F..0x15C9` → `GPAGE=0x7C`), `com_e9_fn_E9_93FC` + `E9_96D3` (55 RX event descriptors & 14 active 8-byte RX payload unpackers), priority-muxed 6-byte packer (`E9:9590`), and Volcano network/mode transition engine (`E9:9B79..ADED`). |
| [src/bcm_com_nm.c](../src/bcm_com_nm.c) | 15 | Depth 5 `sched_com_init` & `sched_com_tick` middleware (`PPAGE 0xFD`/`0xFC`/`0xFB`/`0xF9`/`0xEB`): confirmed to implement the **ISO-TP (ISO 15765-2)** TX/RX state machines (`FC:928B`, `FC:894B`, `FC:9603`), **UDS (ISO 14229)** server (`FC:A591`, `FC:AD35` session `0x1F90`, S3/P2/P2* timers), **246-DTC DEM** (`FD:9FB8`, `FD:A092`, `FD:A562`, `FD:94FC` ignition-cycle aging), and **ECUReset (`0x11`)** sequencer (`FB:ABDC` → `0x5555`/`0xAAAA` + COP reset). |
| [src/bcm_com_signals.c](../src/bcm_com_signals.c) | 15 | Depth 5 `com_sig` / `com_can` engine (`PPAGE 0xF6`/`0xF8`): **156-channel** signal/DTC monitor framework initialized by `com_init_F6_B77F` (`10` `F8` + `83` `F7` + `63` `F6` channels, 4-byte RAM state at `0x3A4C..0x3CF9` + 24-byte `PPAGE 0xF4` descriptor) and partitioned 1-to-1 by Task 1 cadence: `1` at 20 ms (`F6:B4C4`), `64` at 200 ms phase 3 (`F6:B4D0`), `60` at 200 ms phase 5 (`F6:B5F6`, incl. 9 warmup-gated), and `31` at 2000 ms (`F6:B6FE`), plus `com_sig_bitflag_set` (`F6:B40E`), `com_sig_state_helper` (`F6:B428`), and 1 s debouncer (`F6:B6F9`). |
| [src/bcm_can_supervision.c](../src/bcm_can_supervision.c) | 18 | `body_app` CAN supervision (`can_mon_a_*`, `can_mon_b_*`, `can_mon_c_*`, `can_redundant_mon_*`). **`CONFIRMED` correction**: all 4 modules supervise **`MSCAN1` (500 kbps HS-CAN)** exclusively—partitioned by CCC gates (`0xED61`, `0xED18`, `0xEDC1`) rather than 1-to-1 across HSCAN/MSCAN/ICAN—managing DIDs `4090`/`408B`/`40A7`, DTCs `U2107-53` (`0x007D`) / `U2108-53` (`0x007F`), and dual-channel vehicle-speed checksum/rolling-counter ESCL gating (`0x14C2:04`). |
