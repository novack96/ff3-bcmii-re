# Cruise Control, ASL, ACC, FCW, CMbB & City Safety Reverse Engineering (`BV6N-14C094-AS`)

This document consolidates the verified static reverse-engineering findings for Cruise Control, Adjustable Speed Limiter (ASL), Adaptive Cruise Control (ACC), Forward Collision Warning (FCW), Collision Mitigation by Braking (CMbB), and City Safety in the Ford Focus MK3 (MY2012) BCMii (`BV6N-14C094-AS`), local calibration (`BV6N-14C095-AS`), and Volcano signal configuration (`BV6N-14C403-BA`).

Evidence labels follow the workspace convention:
- **`CONFIRMED`**: Directly observed in disassembled HCS12X instructions, Volcano `SIGCFG` descriptors, `FLASH_PF4_9300` tables, `BV6N-14C095-AS` calibration bytes, or workspace DBC definitions (`third_party/ff35-fl-retrofit-kit/05_DBCS_AND_REAL_CAN_LOGS/dbcs/FF35_C1MCA_I.dbc`).
- **`INFERRED`**: Derived directly from surrounding verified state machines, cross-referenced tables, or neighboring signals.
- **`UNKNOWN`**: Not statically resolved inside `BV6N-14C094-AS` and explicitly marked as an analysis boundary.

---

## 1. Architecture & ECU Boundary (`CONFIRMED`)

The BCMii (`ecu_address = 0x726`, MC9S12XEP768) does **not** implement closed-loop vehicle speed regulation (owned by the PCM, `BV61-14C204-*`) or radar longitudinal control (owned by CCM + PCM + ABS). Inside Focus MK3 MY2012 firmware `BV6N-14C094-AS`, Cruise / ASL / ADAS responsibilities span five subsystems:

1. **Central Car Configuration (CCC / AsBuilt) storage & broadcast**: Holds and broadcasts CCC bytes `0xED18` (`#23` Cruise Control), `0xEDE1` (`#224` Adjustable Speed Limiter), `0xED61` (`#96` CMbB), `0xED62` (`#97` FCW), and `0xEDC1` (`#192` City Safety) via `F5:AC32` (`CAN 0x400`).
2. **M60 Steering Wheel Cruise / ASL LIN-to-HS-CAN Bridge (`E2:9B6B`, `E2:9E9E`)**: Receives raw cruise/ASL switch state from the Steering Wheel Module (SWM / SCCM) over LIN (`PID 0x32`), encodes CCC vehicle-variant capability onto LIN (`PID 0xA3`), and forwards debounced/latched switch data (`0x132F`, `0x13BA`) onto HS-CAN (`0x030`, `CcButtnStat`) for the PCM and instrument cluster.
3. **M69 ACC / M66 CMbB / M27 FCW / M68 City Safety CAN Supervision & Arbitration**: 20 ms (`sched_app_slot_3`) monitors checking missing/stale HS-CAN radar/PCM/ABS signals, NVM degradation counters (`0x1609`..`0x160B`), fault deactivation flags (`0x14CA`..`0x14CE`), and BCM status bits on HS/MS-CAN (`0x310`, `0x260`, `0x0C8`, `0x070`).
4. **UDS DIDs & ISO 14229 DTC Monitors**: Exposes NVM counters (`0x408A`, `0x408B`, `0x40A6`), live supervision fault bitmask (`0xD703`), CCC DIDs (`0x8118`, `0x8161`, `0x8162`, `0x81C1`, `0x81E1`), and `F6`/`F7` DTC monitors (`U0104:00`, `U0405:81`, `U0433:68`, `U2107:53`, `U2108:48`, `U2108:53`, `B112B:07/:87/:83`).
5. **Volcano HS-to-MS CAN Gateway (`0x7C:52C0..697C`)**: Routes PCM/CCM/ABS cruise and ACC signals between HS-CAN (`MSCAN1`, 500 kbps) and MS-CAN (`MSCAN0`, 125 kbps).

---

## 2. Central Car Configuration (CCC / AsBuilt) Parameters (`CONFIRMED`)

Application modules read the live CCC RAM mirror at `0xED06..0xEDE3`, where `CCC_Addr = 0xED01 + #N` (`DID = 0x8100 + (#N - 5)` -> `0xED18` maps to `DID 0x8118`, etc.). Cross-checking `FF35_C1MCA_I.dbc` (`BO_ 1024`) with exhaustive 48-block opcode scans of `BV6N-14C094-AS` establishes:

| CCC Addr | FoCCCus `#N` | CCC DID | Feature Name | Total Reads in `14C094` | Exact Read Sites & Checked Values |
|---|---|---|---|---:|---|
| **`0xED18`** | `#23` | `0x8118` | **Cruise Control** *(corrects prior mislabel `CCC_WipersCanMon`)* | 9 | M60: `E2:9DB1`, `E2:9DE1`, `E2:9E12`, `E2:9E23`, `E2:9E34`, `E2:9E46`, `E2:9E63`<br>M69: `E6:B18F`<br>DTC `U0104:00` enable: `F6:9564`<br>Values: `0x01`=None, `0x02`=Standard CC, `0x03`/`0x04`/`0x06`/`0x07`=ACC variants |
| **`0xEDE1`** | `#224` | `0x81E1` | **Adjustable Speed Limiter (ASL)** | 6 | M60: `E2:9DAA`, `E2:9E18`, `E2:9E2A`, `E2:9E3B`, `E2:9E59`, `E2:9E76`<br>Values: `0x01`=Without ASL, `0x02`=With ASL |
| **`0xED61`** | `#96` | `0x8161` | **Collision Mitigation by Braking (CMbB)** | 1 | M66: `E6:B9DE` (`can_mon_a_fn_E6_B9C9`, checks `0x02..0x07`) |
| **`0xED62`** | `#97` | `0x8162` | **Forward Collision Warning (FCW)** *(corrects prior mislabel `TPMS/DDS Type`)* | 1 | M27: `DB:A195` (`ed62_arb_tick`, checks `0x02`, `0x03`, `0x04`) |
| **`0xEDC1`** | `#192` | `0x81C1` | **City Safety** | 1 | M68: `E6:92BD` (`can_mon_c_fn_E6_9295`, checks `0x02`, `0x03`) |

- **CCC Broadcast (`CAN 0x400`) (`CONFIRMED`)**: `F5:AC32` (`sig_f5_fn_F5_AC32` in [`disasm/pages/page_F5.asm`](file:///home/novak/git/sync3/bcmii/disasm/pages/page_F5.asm#L10995)) multiplexes 7-byte CCC blocks indexed by `0x3D64`/`0x3D65` via RAM buffer `0x56F7` (`SIGCFG` frame `0x7C:2D96`; HS `0x7C:6ABC`, MS `0x7C:B1CA`, I `0x7C:D04A`).

---

## 3. M60: Steering Wheel Cruise & ASL LIN-to-HS-CAN Bridge (`CONFIRMED`)

M60 (`sensor_fallback_tick` / `sensor_fallback_init` in [`disasm/pages/page_E2.asm`](file:///home/novak/git/sync3/bcmii/disasm/pages/page_E2.asm#L3817-L4226)) was previously tagged `INFERRED` as a generic sensor fallback. Full instruction trace and Volcano `SIGCFG` signal decoding confirm it is the dedicated **SWM/SCCM Cruise & ASL LIN <-> HS-CAN bridge**.

### 3.1 Functions & Call Chain

| Address | Symbol | Role | Scheduling / Caller |
|---|---|---|---|
| `E2:9E9E` | `sensor_fallback_init` | Loads 4 `BV6N-14C095-AS` timers (`0x30F4..0x30F7`), clears state/accumulators | Init (`E8:B88F`) |
| `E2:9B6B` | `sensor_fallback_tick` | Evaluates `0x14EE:02` error/timeout state, latches/falls back `0x123A`->`0x6058` and `0x12FF`->`0x605A`, applies `0xED18`/`0xEDE1` gating to HS `0x030` & LIN `PID 0xA3` | Task 1 `sched_app_slot_6` (`E8:BB06`) |
| `EA:B27C..B291` | `hal_ea_fn_EA_A108` | Unpacks LIN RX `PID 0x32` (`fbuf=0x2698`) into `0x12FF` and `0x123A` | CAN/LIN RX HAL |
| `E9:805E..808A` | — | Packs `0x13BA` and `0x132F` into HS-CAN `0x030` (`fbuf=0x262C`, signaled by `0x37B8`) | CAN TX pack |
| `E9:8B1E..8BCF` | — | Packs `0x1334` and `0x13BB` into LIN TX `PID 0xA3` (`fbuf=0x26C4`) | LIN TX pack |

### 3.2 Control & Signal Encoding Rules (`E2:9DAA..9E98`)

1. **HS-CAN `0x030` Bridge Output (`0x132F`, `0x13BA`, `0x37B8`)**:
   - **Enable condition**: `(0xEDE1 == 2) || (0xED18 in {2, 3, 4, 6, 7})`.
   - **When enabled**: `0x132F = 0x6058` (live `0x123A` when valid, or fallback `0x002F` on error timeout), `0x13BA = 0x605A` (live `0x12FF` or `0x6061`=`0`), and writes `0x37B8 = 0xFF` (`E2:9DDE`).
   - **When disabled**: `0x132F = 0x0000`, `0x13BA = 0x00` (and still triggers `0x37B8 = 0xFF`).
2. **LIN TX `PID 0xA3` Switch Configuration Output (`0x1334`, `0x13BB`)**:
   - **`0x1334`** (2-bit mode, `15|2@0+`): `0xED18 == 1 -> 0`; `0xED18 == 2 -> 1`; `0xED18 in {3,4,6,7} -> 2`; default `0`.
   - **`0x13BB`** (4-bit combo variant, `5|4@0+`):
     - `(ED18=1, EDE1=1) -> 0`
     - `(ED18=2, EDE1=1) -> 3`
     - `(ED18=2, EDE1=2) -> 4`
     - `(ED18 in {3,4,6,7}, EDE1=1) -> 7`
     - `(ED18 in {3,4,6,7}, EDE1=2) -> 8`
     - Any other pair -> `0`

### 3.3 M60 RAM Variables & `BV6N-14C095-AS` Calibrations

| RAM / NVM Address | Type | Role / Value |
|---|---|---|
| `0x123A` | `uint16_t` | Raw 11-bit SWM button word unpacked from LIN `PID 0x32` (`EA:B27C..B291`) |
| `0x12FF` | `uint8_t` | Raw SWM status unpacked from LIN `PID 0x32` (`EA:B27C..B291`) |
| `0x14EE:02` | flag bit | Input timeout / error trigger checked via `BRCLR 0x14ee,0x2` at `E2:9C46` (writer `UNKNOWN`, see §7) |
| `0x132F` | `uint16_t` | HS `0x030` `CcButtnStat` (`34\|11@0+`, UB bit 55, `SIGCFG 0x262C`; live `0x6058`, fallback `0x002F`, or `0x0000`) |
| `0x13BA` | `uint8_t` | HS `0x030` 2-bit status (`54\|2@0+`, UB bit 58, `SIGCFG 0x262C`) |
| `0x1334` | `uint8_t` | LIN `PID 0xA3` 2-bit Cruise config (`15\|2@0+`, `SIGCFG 0x26C4`: `0/1/2`) |
| `0x13BB` | `uint8_t` | LIN `PID 0xA3` 4-bit Cruise+ASL config (`5\|4@0+`, `SIGCFG 0x26C4`: `0/3/4/7/8`) |
| `0x37B8` | `uint8_t` | HS `0x030` TX transmit request flag (`0xFF`) |
| `0x6050` / `0x6052` | `uint16_t` | Initialized from `14C095[0x30F4]*100` (`400`) and `14C095[0x30F5]*100` (`100`) |
| `0x6054` / `0x6056` | `uint16_t` | Timeout thresholds converted via float helper `FD_8138` from `0x30F6` (`1000` ms) and `0x30F7` (`2000` ms) |
| `0x6058` / `0x605A` | `uint16_t` / `uint8_t` | Latched button (`0x123A` or `0x002F`) and latched status (`0x12FF` or `0x6061`) |
| `0x605B` / `0x605D` / `0x605F` | `uint16_t` | Fault accumulator (`0x605B`), recovery target `0x03E8` (`1000` ms, `0x605D`), recovery timer `+0x64` (`100` ms/tick, `0x605F`) |
| `0x6061` / `0x6062` / `0x6063` | `uint8_t` | Fallback status (`0`), internal state flags (`0x6062`), calibration reload request flag (`1` at `0x6063`) |

| `14C095` Offset (`GPAGE=0x7F`) | VBF Physical Addr | Raw Value | Scaled Purpose |
|---|---|---:|---|
| `0x30F4` | `0x00FCB0F4` | `0x04` (`4`) | `4 * 100 = 400` -> `0x6050` |
| `0x30F5` | `0x00FCB0F5` | `0x01` (`1`) | `1 * 100 = 100` -> `0x6052` |
| `0x30F6` | `0x00FCB0F6` | `0x0A` (`10`) | `1.0 s` (`1000` ms) -> `0x6054` |
| `0x30F7` | `0x00FCB0F7` | `0x14` (`20`) | `2.0 s` (`2000` ms) -> `0x6056` |

---

## 4. ACC, FCW, CMbB & City Safety CAN Supervision Modules (`CONFIRMED`)

All four ADAS supervisors run at 20 ms cadence in Task 1 `sched_app_slot_3` (`E8:BACB..BAE0`).

### 4.1 M69 — ACC HS-CAN Supervision (`can_mon_b_*`)

- **Functions & C99 Reconstruction**: `E6:B85F` (`can_mon_b_init`), `E6:B722` (`can_mon_b_tick`, `sched_app_slot_3` `E8:BACF`), `E6:AA00` (`can_mon_b_poll_flags`), `E6:B16A` (`can_mon_b_sm`), plus sub-handlers `E6:A64B`, `E6:A679`, `E6:A79B`, `E6:A8E4`, `E6:AD88`, `E6:B0BC` — reconstructed in [`src/bcm_can_supervision.c`](file:///home/novak/git/sync3/bcmii/src/bcm_can_supervision.c#L891-L1338).
- **Activation Gate (`E6:B18F`)**: Active when `0xED18 in {3, 4, 6, 7}` (ACC enabled in CCC) and Ignition Run (`0x1310 == 7`, `0x1311 == 3`, `0x130F == 0`) -> drives `0x14C3:20`.
- **7 Supervised HS-CAN RX Signals** (matched by `(flg, fm)` in `BV6N-14C403-BA` `SIGCFG`):
  1. `0x37E6` (`EA:A298`): HS `0x1A0 +B1 10|3@0+` (`AccState`, `0x7C:0B9A`) -> `0x140C`
  2. `0x3716` (`EA:A37E`): HS `0x270 +B0 5|1@0+` (`PcmSig277Flag`, `0x7C:0B8E`) -> `0x120B`
  3. `0x3737` (`EA:A174`): HS `0x250 +B0 1|10@0+` (`AccAccelPred`, `0x7C:0A56`) -> `0x122B`
  4. `0x37E1` (`EA:A157`): HS `0x2D0 +B1 13|1@0+` (`0x7C:0A3E`) -> `0x140A`
  5. `0x3729` (`EA:A6FD`): HS `0x2D0 +B1 10|1@0+` (`0x7C:1032`) -> `0x1212`
  6. `0x373C` (`EA:A5AD`): HS `0x250 +B3 31|8@0+` (`0x7C:0B5E`) -> `0x1232`
  7. `0x3714` (`EA:A12F`): HS `0x1A8 +B2 23|1@0+` (`0x7C:0A32`) -> `0x120A`
- **State Struct & Outputs**:
  - `can_mon_b_ram_t` at **`0x5C33..0x5CB4`** (`sizeof == 130` bytes in [`src/bcm_structs.h`](file:///home/novak/git/sync3/bcmii/src/bcm_structs.h#L630-L707)).
  - Sub-SM `E6:A8E4..A9FF` monitors `0x140A:01`, `0x140C >= 4` (`AccState`), and `0x5CB1:01/04/08`, managing `0x5CAF:30`, `0x5CB0:40`, and setting **`0x14CB:20`** when timer `0x5C85 >= 0x5C6B` (triggering `U2108:48` at `F6:AD63`). Sub-SM `E6:A79B` drives `0x14CA:10` and `0x14C4:02`.
  - Outputs: `0x14CB` fault bits (`0x01`, `0x02`, `0x04`, `0x10`, `0x20`, `0x40`), `0x1416:01`, `0x1316:20` (HS `0x310 B1 8|1@0+ UB=46`, `0x7C:11BE` `BcmTx140E28`) signaled via `0x3798`, `0x1609` (NVM degradation counter -> `DID 0x408A`), and `0x14EB:01` / `0x3846` (mirrored from `U2108:53` via `F6:BA42`).
- **20 `BV6N-14C095-AS` Calibrations (`GPAGE=0x7F`, `0x00FCB0xx`)**:

| Offset | Value | Role | Offset | Value | Role |
|---|---:|---|---|---:|---|
| `0x302D` | `30` (`0x1E`) | `300 s` timeout (`5 * 60` or scaled) | `0x3092` | `40` (`0x28`) | `4.0 s` timer |
| `0x3088` | `30` (`0x1E`) | `3.0 s` timer | `0x3093` | `10` (`0x0A`) | `1.0 s` timer |
| `0x3089` | `50` (`0x32`) | `5.0 s` timer | `0x309E` | `10` (`0x0A`) | `1.0 s` timer |
| `0x308A` | `12` (`0x0C`) | `1.2 s` timer | `0x309F` | `10` (`0x0A`) | `1.0 s` timer |
| `0x308C` | `50` (`0x32`) | `10.0 s` timer (`*200` ms) | `0x30A0` | `10` (`0x0A`) | `1.0 s` timer |
| `0x308D` | `0` (`0x00`) | NVM decrement step (`can_mon_update_nvm_counter`) | `0x30A2` | `10` (`0x0A`) | `1.0 s` timer |
| `0x308E` | `3` (`0x03`) | NVM increment step (`can_mon_update_nvm_counter`) | `0x30A3` | `10` (`0x0A`) | `1.0 s` timer |
| `0x308F` | `50` (`0x32`) | `1.0 s` timer (`*20` ms) | `0x30A5` | `10` (`0x0A`) | `1.0 s` timer |
| `0x3090` | `50` (`0x32`) | `1.0 s` timer (`*20` ms) | `0x30A6` | `10` (`0x0A`) | `1.0 s` timer |
| `0x3091` | `50` (`0x32`) | `1.0 s` timer (`*20` ms) | `0x30B7` | `10` (`0x0A`) | `1.0 s` timer |

### 4.2 M27 — Forward Collision Warning (FCW) Arbiter (`ed62_arb_*`)

- **Functions**: `DB:A4F0` (`ed62_arb_init`), `DB:A0E8` (`ed62_arb_tick`, [`disasm/pages/page_DB.asm`](file:///home/novak/git/sync3/bcmii/disasm/pages/page_DB.asm#L4445-L4885)), invoked by `sched_app_slot_3` (`E8:BADB`, 20 ms).
- **Gate & Inputs**: Active when `0xED62 in {2, 3, 4}` (FCW) and Ignition Run (`0x1310==7`, `0x1311==3`, `0x130F==0`). Polls RX flags `0x37E3` (`HS 0x040 +B1 8|1@0+`, `0x7C:0E16` -> `0x140A`) and `0x373C:04` (`HS 0x250 +B3`).
- **RAM & Outputs**: Uses **`0x6767..0x6788`**; sets `0x14C3:80`, `0x14CC:20` (exposed in `DID 0xD703`), **`0x1319:10`** (`0x7C:1356` HS `0x260 B0 4|1@0+`, and `0x7C:274E` MS `0x070 BCM_AccFcwStatus B6 50|1@0+`), and TX trigger `0x37A6 = 0xFF`.
- **5 `BV6N-14C095-AS` Timers (`*100 ms`)**: `0x30A6=10` (`1.0 s -> 0x676F`), `0x30B1=10` (`1.0 s -> 0x6769`), `0x30B2=30` (`3.0 s -> 0x6767`), `0x30B3=50` (`5.0 s -> 0x676B`), `0x30B7=10` (`1.0 s -> 0x676D`).

### 4.3 M66 (CMbB) & M68 (City Safety) Supervision Peers

- **M66 — CMbB (`can_mon_a_*`, `E5:8B8B` / `E6:B9C9`)**: `0xED61 in {2..7}` (`#96`), state struct at `0x5CB7` (`sizeof == 140`), NVM counter **`0x160A`** (`DID 0x408B`), fault flags in `0x14CA`, `0x14EB:02`/`0x3847` (`U2107:53` mirror), and TX bit `0x1316:40` (HS `0x0C8 B2 16|1@0+`).
- **M68 — City Safety (`can_mon_c_*`, `E6:A47C` / `E6:9295`)**: `0xEDC1 in {2, 3}` (`#192`), state struct at `0x5B99` (`sizeof == 152`), NVM counter **`0x160B`** (`DID 0x40A6`), fault flags in `0x14CD`/`0x14CE`, and TX bits `0x131B:08`/`0x04`.

---

## 5. UDS DIDs & ISO 14229 DTC Monitors (`CONFIRMED`)

### 5.1 UDS ReadDataByIdentifier (`0x22`) Dispatch & Cruise/ADAS DIDs

Verified against the `F4:93DC` sorted DID table (`331` DIDs, `0x0202..0xF1AF`, sum of 4 sub-counts `0x7D:1672..1678 = 0 + 0 + 0x0145 + 0x0006`), `0x7D:1681` metadata array (`0x0152 = 338` 3-byte records), `F4:9E31` exact byte-length array, and the `cw_switch_tab16_abs` table at `FA:8018` (`338` cases starting at `FA:801C`, `default = 0x953E`, matching `0x7D:1681` on 337/338 entries):

| DID | Table Index | Len (`0x1E31`) | Dispatch Stub -> Handler | Returned RAM Variable(s) & Meaning |
|---|---:|---:|---|---|
| **`0x408A`** | `35` | `1` B | `FA:83BF` -> `FB:B273` (`get_ram1609`) | `0x1609`: M69 ACC NVM degradation counter *(previously off-by-one as `408B`)* |
| **`0x408B`** | `36` | `1` B | `FA:83CE` -> `FB:B27D` (`get_ram160A`) | `0x160A`: M66 CMbB NVM degradation counter *(previously off-by-one as `4090`)* |
| **`0x40A6`** | `50` | `1` B | `FA:8428` -> `FB:B4CA` (`get_ram160B`) | `0x160B`: M68 City Safety NVM degradation counter *(previously off-by-one as `40A7`)* |
| **`0xD703`** | `166` | `2` B | `FA:877F` -> `FA:B328` | Live 16-bit ADAS supervision fault bitmask:<br>Byte 0 (`b7..b0`): `[0x14CB:01, 0x14CA:01, 0x14CC:20, 0x14D1:04, 0x14CB:04, 0x14CA:04, 0x14CB:02, 0x14CA:02]`<br>Byte 1 (`b7..b0`): `[0x14CA:10, 0x14CB:10, 0x14CA:08, 0x14CA:20, 0x14D1:08, 0, 0, 0]` |
| **`0xDE04`** | `179` | `1` B | `FA:87F7` -> `FA:B61C` | `0x16E0:01` NVM wakeup flag |
| **`0x8118`..`0x81E1`** | — | 1 B | CCC RAM mirror `0xED06..0xEDE3` | Live AsBuilt CCC bytes (`0xED18`, `0xED61`, `0xED62`, `0xEDC1`, `0xEDE1`) |

*(Note: `DID 0x4090` (`idx=37`, 2 B -> `FB:B287` `0x1293`) and `DID 0x40A7` (`idx=51`, 4 B -> `FB:B4D4` `0x1644:01`) and `DID 0xDE00` (`idx=178`, 50 B -> `FA:B523` `0x1D84`/`0x1D95`) are unrelated to Cruise/ACC.)*

### 5.2 ISO 14229 DTC Monitors (`FLASH_PF4_9300` `+0x1039` & `+0x1955`)

| DTC | Table Index | Monitor Channel (`0x7D:2C55`) | Handler(s) | Fault Trigger / Notes |
|---|---|---|---|---|
| **`U0104:00`** | `0x64` | `ch=118` (`0x7D:3765`) | `F6:9526`, `F6:9537`, `F6:9564` | Lost Comm with Cruise Control Module (CCM); enable checks `0xED18 in {3,4,6,7}`; RX `0x38D5`->`0x3C4D` |
| **`U0405:81`** | `0x76` | `ch=136` (`0x7D:3915`) | `F6:A5AF`, `F6:A5B2` | Invalid Data from CCM; tests `0x14CA:08/10/20 \| 0x14CB:10` |
| **`U0433:68`** | `0x77` | `ch=137` (`0x7D:392D`) | `F6:A66A` | Invalid Data from Front Distance Sensing Module; tests `0x14CD:80 \| 0x14CE:01/02` |
| **`U2107:53`** | `0x7D` | `ch=145` (`0x7D:39ED`) | `F6:AC99`, `F6:BA42` | CMbB Deactivated; `!(0x15C6:04) && (0x14CA:40)` (one-shot `0x15C6:04` cleared at `F6:B5EC`, mirrored to `0x14EB:02`/`0x3847`) |
| **`U2108:48`** | `0x7E` | `ch=146` (`0x7D:3A05`) | `F6:AD63` | ACC SW / Supervision Fail; tests `0x14CB:20` (driven by `can_mon_b_fn_E6_A8E4` `E6:A8E4`) |
| **`U2108:53`** | `0x7F` | `ch=147` (`0x7D:3A1D`) | `F6:AE0F`, `F6:BA42` | ACC Deactivated; `!(0x15C6:02) && (0x14CB:40)` (one-shot `0x15C6:02` cleared at `F6:B5EC`, mirrored to `0x14EB:01`/`0x3846`) |
| **`B112B:07`** | `0x2C` | `ch=49` (`0x7D:30ED`) | `F7:9D67` | Steering Wheel Module Mechanical/Stuck fault (`ED:9E86` -> `0x38EE`, `0x14F3:02`, `0x14FE`) |
| **`B112B:87`** | `0x2E` | `ch=50` (`0x7D:3105`) | `F7:9E71` | Steering Wheel Module Missing Message fault |
| **`B112B:83`** | `0x2D` | `ch=51` (`0x7D:311D`) | `F7:9F4D`, `F7:9F7A` | Steering Wheel Module Signal Protection / Checksum fault |

---

## 6. Volcano HS-to-MS CAN Gateway Forwarding (`CONFIRMED`)

The Volcano signal gateway table in `BV6N-14C403-BA` (`0x7C:52C0..697C`, `291` entries) forwards relevant powertrain/chassis/ACC HS-CAN frames (`MSCAN1`) to MS-CAN (`MSCAN0`, cluster/IPC/FCIM/display consumers):

- **`HS 0x040`** -> `MS 0x070` (11 routes at `0x7C:52D4..5C84`), `MS 0x020` (`0x7C:5360, 56BC, 5BF8, 5C98`), `MS 0x03A` (`0x7C:5C5C`)
- **`HS 0x060 +B5`** -> `MS 0x03A B2` (`0x7C:6828`)
- **`HS 0x1A0`** (`AccState` etc.) -> `MS 0x080 B5` (`0x7C:570C`), `MS 0x1B0 B3/B4` (`0x7C:5478, 548C`), `MS 0x220 B1` (`0x7C:5E00`)
- **`HS 0x200`** -> `MS 0x03A B4` (`0x7C:683C`), `MS 0x1A8`, `MS 0x360`, `MS 0x370`
- **`HS 0x280`** -> `MS 0x1B0 B0` (`0x7C:68A0`), `MS 0x370`, `MS 0x415`

---

## 7. PCM (`BV61-14C204-NK`/`SP`) ↔ BCMii HS-CAN Contracts & 5 s Clutch-Cancel Auto-Resume Patch (`CONFIRMED`)

Cross-referencing the stock TriCore PCM executables (`vbf/BV61-14C204-NK.vbf`, `vbf/BV61-14C204-SP.vbf`) against `BV6N-14C094-AS` and `BV6N-14C403-BA` establishes the complete zero-PCM-flash signal contract used by [`patches/cc_clutch_auto_resume_14c094.asm`](file:///home/novak/git/sync3/bcmii/patches/cc_clutch_auto_resume_14c094.asm):

### 7.1 Verified Scheduler Cadence & Compressed Volcano RX Fixed-RAM Layout
- **Task 1 Scheduler Timing (`CONFIRMED`)**: Base tick = `5 ms` (11-slot table copied from `D4:9DB9 -> 0x36B6`). Slot 5 (`D6:927C`, `period = 20` ticks = **`100 ms`**, `10 Hz`) invokes `sched_app_slot_6` (`E8:BAFE`). Slot 8 (`D6:91D4`, `period = 2` ticks = `10 ms`) invokes `E9:8000` -> `E9:AC52` (`SIGCFG 0x7C:1212`) to pack `0x132F` into HS-CAN `0x030` (`34|11@0+`) and assert `CcButtnStat_UB` (`0x2632 |= 0x80`).
- **HS-CAN `0x030` Sole Writer**: `sched_app_slot_6` at `0x7A3B06` (`E8:BB06`, VBF `blk_25_0x00E88000` `+0x3B06`) calls `M60 sensor_fallback_tick` (`4A 9B 6B E2`), which writes `0x132F` and `0x37B8 = 0xFF` every `100 ms`.
- **Existing XGATE `MSCAN1` RX Buffers (zero `SIGCFG` edits required)**: XGATE packs compressed bytes per `bmask` (bit 0 = B0 .. bit 7 = B7) in `src/bcm_xgate_can.c`:

| HS-CAN Frame | PCM COM Desc | `SIGCFG` Desc / `fbuf` / `bmask` | BCMii Live RAM | Confirmed Encoding & PCM Anchor |
|---|---|---|---|---|
| **`0x138`** Clutch Pedal Pos | `0x80021A8C` | `0x7C:6C66` / `0x25B5` / `0x5C` | **`0x1414`** (`u16` BE, via `EA:A29B..A2A4` `0x7C:0BBE`) | `17\|10@0+`, `0.1%/bit`, `0..1000` (`25.0%` = `250` / `0x00FA`; `> 1000` invalid); PCM `0x801353BC..53D4`, `0x801449D0..4A12` |
| **`0x060`** CC State | `0x80022284` | `0x7C:6BA2` / `0x25EB` / `0xFE` | **`0x25F1 & 0x07`** (B7 atomic `u8`) | `0`=OFF, `1`=STANDBY/CANCELLED, `2`=ACTIVE, `3`=ACTIVE_OVR, `4`=FAULT/INHIBITED; PCM `0x80180D1C..0D60` |
| **`0x200`** `CcModeActl` | `0x800219C4` | `0x7C:6D0E` / `0x2598` / `0xFD` | **`0x259D & 0x0E`** (B6 atomic `u8`) | `(B6 & 0x0E) >> 1`: `0`=`NotActive`, `1..7`=Active; PCM `0x801448FE..490A` |
| **`0x030`** `CcButtnStat` | `0x800208D0` | `0x7C:69A4` / `0x262C` (`0x7C:1212`) | **`0x132F`** (`u16` BE) | `0x0000`=idle, `0x002F`=LIN fallback, **`b5=0x0020`**=dedicated `RES`, **`b6=0x0040`**=combo `CAN/RES`; PCM **`popcount <= 1`** (`0x8017DBA4..DC4E`) |

### 7.2 PCM `0x030` `CcButtnStat` Single-Bit Constraint (`CONFIRMED`)
- PCM `0x80134C6A..0x80134D0C` unpacks all 11 bits (`b0..b10`) into separate booleans (`[a0]-0x70BA..0x70B2`).
- PCM `0x8017DBA4..0x8017DC4E` sums all 11 booleans and **rejects any frame with popcount > 1** — **never** transmit `b5 | b6` (`0x0060`) simultaneously.
- **`b5` (`0x0020`, `[a0]-0x70B7`)** is the dedicated `RES` button (accepted unconditionally in `0x8017D85A` and `0x8017DDA4 -> 0x8017DDF8 -> [a0]-0x703E`). **`b6` (`0x0040`, `[a0]-0x70B6`)** is combo `CAN/RES` (gated on `cc_sm == 2` at `0x8017DD66..DD9E`).
- PCM CC task runs at `40 ms` (`0.04f`) with RES hold threshold `[a1]-0x2F64 = 0.0 s` (`NK`) / `180.0` (`SP` — raw calibration float); a **`200 ms` (`2`-tick) pulse** sends ~20 consecutive `0x030` frames across ~5 PCM cycles without triggering the 60-tick stuck-button monitor.

### 7.3 MPU-Verified Code Cave, Safe RAM & Patch Summary
- **Hook**: `0x7A3B06` (`E8:BB06`, `blk_25_0x00E88000 + 0x3B06`): `4A 9B 6B E2` -> `4A 80 00 D2` (`CALL 0x8000, 0xD2`).
- **Code Cave**: `0x748000` (`D2:8000`, `blk_02_0x00D28000`, `430` bytes) — covered by **MPU Descriptor 5** (`0x740000..0x75FFFF`, S12X exec allowed, WP=1). Zero overlap with `D3:8000` (`auto_rear_wiper_follow_front.asm`) or `DD:917D` (`comfort_turn_signal_count_14c094.asm`).
- **RAM State Block**: `0x7900..0x7903` (global `0x0FF900..0x0FF903`, 4 bytes: magic `0xA5`, FSM state `0..3`, 100 ms timer, 300 ms active-CC grace counter) — covered by **MPU Descriptor 0** (`0x000000..0x0FF9FF`, S12X R/W allowed), outside Task 2 guarded RAM (`0x7A00..0x7A9F`, Descriptor 1), above `BSS[2]` (`0x5002..0x7207`), below XGATE RAM (`0x7C00..0x7FFF`), zero stock references. Re-initialized before `M60` runs whenever `0x6063 != 0` or `0x7900 != 0xA5`.
- **Safety Guards**: Requires `0xED18 == 0x02` (standard CC), `0x1310 == 0x07` (Run), `0x130F == 0x00` (Normal), `0x140B == 0x00` (not Reverse), `0x14EE:02 == 0`, hardwired brake `0x110B:80 == 0`, CAN brake `0x1212:20 == 0`, `0x132F == 0x0000` (no real button / `0x002F` fallback), and `0x1414 <= 1000`.
- **Verification**: [`tools/test_cc_clutch_auto_resume.py`](file:///home/novak/git/sync3/bcmii/tools/test_cc_clutch_auto_resume.py) checks the exact 2-block diff and executes all 12 behavioral/safety/boundary scenarios directly through the emitted HCS12X opcodes.

---

## 8. Explicit `UNKNOWN` Boundaries

1. **Writer of `0x14EE:02` (M60 timeout/error flag at `E2:9C46`) (`UNKNOWN`)**: An exhaustive byte scan of all 48 blocks in `BV6N-14C094-AS` found **zero** direct `14 EE` bit-`0x02` writers (only `0x14EE:80` at `EC:B940`/`EC:B95D` and `0x14EE:20` at `ED:A914`). Whether `0x14EE:02` is written indirectly via an indexed pointer (`LIN`/`COM` error table) or is an unused fault hook cannot be proven statically from direct `BSET`/`BCLR` instructions alone.
2. **Remaining Switch Bitfields inside `0x123A` / `0x132F` (`CcButtnStat`) (`PARTIAL — b5/b6 CONFIRMED`)**: `b5` (`0x0020`, dedicated `RES`), `b6` (`0x0040`, combo `CAN/RES`), and the PCM `popcount <= 1` rule are now **`CONFIRMED`** directly from `BV61-14C204-NK`/`SP`. Physical switch labels for the remaining 9 bits (`b0..b4`, `b7..b10`) remain outside the scope of this BCMii analysis and must come from full PCM/SWM RE or live LIN/HS-CAN capture.
3. **Closed-Loop Speed & Radar Control Laws (`External to BCMii`)**: Target speed maintenance, resume ramps, headway gap control, and braking intervention live inside PCM (`BV61-14C204-*`), CCM, and ABS, not in `BV6N-14C094-AS`.
