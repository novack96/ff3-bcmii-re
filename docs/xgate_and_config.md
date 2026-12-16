# XGATE Coprocessor, Peripherals & Local Configuration (`BV6N-14C094-AS` / `BV6N-14C095-AS`)

## 1. XGATE Coprocessor Architecture (`PPAGE 0xE1` + `EA:9DDE`)

### 1.1 XGATE & Interrupt Routing Initialization (`FUN_7a9dde` / `EA:9DDE`)
`FUN_7a9dde` (see [page_EA.asm](../disasm/pages/page_EA.asm)) initializes the MC9S12XEP768 XGATE coprocessor and routes high-rate interrupts away from the S12X CPU:
- **XGATE Vector & Stack Pointers** via `XGISPSEL` (`0x0385`) and `0x0386`:
  - `XGISPSEL = 0`: `XGVBR = 0x7FDC`
  - `XGISPSEL = 1`: `XGISP74 = 0xFD40` (`0xFC40 + 0x100`)
  - `XGISPSEL = 2`: `XGISP31 = 0xFD44` (`0xFD40 + 4`)
- **Interrupt Routing (`INT_CFADDR = 0x0127`, `INT_CFDATA0..7 = 0x0128..0x012F`)**:
  - Writes `0x81` (`RQST = 1` -> route to XGATE, priority `1`) to:
    - `0x70` group (`0x012A`, `0x012C` — PIT timer channels)
    - `0xA0` group (`0x0128`, `0x0129`, `0x012C`, `0x012D` — CAN1/CAN2 RX/TX)
    - `0xB0` group (`0x0128`, `0x0129` — CAN0 RX/TX)
    - `0xD0` group (`0x0128`, `0x0129` — ATD/Port channels)
  - Note: this explains why the S12X CPU vector trampoline entries for `CAN0 RX/TX` (`0xFFB2`/`0xFFB0`), `CAN1 RX/TX` (`0xFFAA`/`0xFFA8`), and `CAN2 RX/TX` (`0xFFA2`/`0xFFA0`) point to the `BGND` stub (`EB:A29C`), whereas CAN Wake-up & Error vectors remain active on the S12X CPU.
- **Enable**: `XGMCTL` (`0x0380`) = `0xFBC1` (`XGE | XGFRZ | XGDBG | XGSS | XGFACT` + enable mask).
- **S12X ↔ XGATE Software Triggers**: `XGSWT` (`0x0398`) is written in `EB:A3D8` (`STD 0x398` with `#0x4000`), `EB:A415`, `EB:A423`, and `EB:A434`; XGATE software trigger interrupts (`0xFF62..0xFF6A`) invoke `EB:A2B1..EB:A43D`.

### 1.2 XGATE Binary Code Image (`0x00E18400`–`0x00E18936`)
- Mapped at Ghidra `0x784400`–`0x784936` (`E1:8400`–`E1:8936`, XGATE `0x4400`–`0x4936`, executed in-place from Flash) with `XGATE = 1` context bit set in [page_E1.asm](../disasm/pages/page_E1.asm).
- Implements the **Volcano CAN TX/RX Engine** (`5` functions: `xg_find_first_set_bit_256`, `xg_can_abort_lowest_prio_tx_buf`, `xg_can_tx_schedule`, `xg_can_tx_isr`, `xg_can_rx_isr`; reconstructed in [bcm_xgate_can.c](../src/bcm_xgate_can.c)) reading Volcano `SIGCFG` (`BV6N-14C403-BA.vbf`) from XGATE `0x0800`–`0x3FFF` (`PPAGE 0xE0`).
- `0x784912`–`0x784936` (`XG:0x4912`–`0x4936`) holds the 3-controller CAN descriptor table (`CAN1`/`CAN0`/`CAN2` -> `0x0920`/`0x0940`/`0x0960`, RAM `0xA04A`/`0xA3C8`/`0xA412`), SIGCFG root pointer `0x0800`, and TX buffer bitmasks.
- XGATE RAM vector table (`0x8000`–`0x81C3`) and ATD/PIT/CAN RAM dispatchers (`0x8204`–`0x8FB1`) are copied from `D4:9E32` to `0x0F8000`–`0x0F8FB1` by `_Startup_CopyDown`.

---

## 2. Verified S12X Hardware Peripheral Register Map

Non-immediate memory accesses observed in [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm) confirm the following MC9S12XEP768 peripherals:

| Address Range | Module | Key Observed Registers / Sites |
| :--- | :--- | :--- |
| `0x0010`–`0x001E` | MMC / Core / IRQ | `0x0010` (`GPAGE`), `0x0011` (`DIRECT`, stays `0x00`), `0x0013` (`MMCCTL1 = 0x0F`), `0x0015` (`PPAGE`), `0x0016` (`RPAGE`), `0x0017` (`EPAGE`), `0x001E` (`IRQCR` at `EB:A196`) |
| `0x0034`–`0x003F` | CRG (Clock & Reset) | `0x0037` (`CRGFLG` at `EB:A755`), `0x0038` (`CRGINT` at `EB:A1C7`), `0x003A` (`PLLCTL` at `EB:A69B`) |
| `0x0040`–`0x007F` | ECT (Enhanced Capture Timer) | `0x0049`, `0x004A`, `0x004C` (`EA:8587`, `EA:864B`, `EA:8F50`) |
| `0x00C8`–`0x00F7` | SCI / SPI | Base `0x00C8` (`LDX #0xc8` at `DF:BD13`), `0x00F0` (`LDX #0xf0` at `F8:9A4F`) |
| `0x0100`–`0x0113` | FTM (Flash / D-Flash) | `0x0106` (`FSTAT` at `EB:B35F`), `0x010A` (`FCCOB` at `EB:B366`) |
| `0x0114`–`0x011F` | MPU (Memory Protection Unit) | `0x0114` (`MPUDESC`/page sel at `EB:A29E`), `0x0119`–`0x011F` configured in `EA:9E5F` |
| `0x0120`–`0x012F` | INT (Interrupt Controller) | `0x0127` (`INT_CFADDR`), `0x0128`–`0x012D` (`INT_CFDATA*` in `EA:9E0A..9E4B`) |
| `0x0140`–`0x01FF` | MSCAN0 / MSCAN1 / MSCAN2 | Error/wake ISRs on S12X; RX/TX routed to XGATE via `INT_CFDATA` |
| `0x0300`–`0x033F` | ATD (ADC) | `0x0300` (`EA:8134`) |
| `0x0340`–`0x0357` | PIT (Periodic Interrupt Timer) | `0x0342` (`PITINTE` at `EB:A9BF`), `0x0344`/`0x0345` (`PITTF` at `EB:AD89`, `EB:A44E`) |
| `0x0380`–`0x039F` | XGATE Control | `0x0380` (`XGMCTL`), `0x0385` (`XGISPSEL`), `0x0386` (`XGVBR`/`XGISP*`), `0x0398` (`XGSWT`) |

---

## 3. Local Configuration Data (`BV6N-14C095-AS`) & Far Tables

### 3.1 `BV6N-14C095-AS.VBF` (`0x00FCB000`–`0x00FCBFF9`)
- Mapped inside `PPAGE 0xFC` (`0x7F3000`–`0x7F3FF9` in Ghidra), filling the upper 4 KB of `PPAGE 0xFC` immediately after `BV6N-14C094-AS`'s `0x00FC8000`–`0x00FCAFFF` (`FLASH_PFC_8000` ends at `0x7F2FFE` `RTC`).
- **3 VBF Blocks** (`2,567` bytes total):
  - `0x00FCB000` (`1,785` B): 24-byte ASCII part header `"BV6N-14C095-AS\0..."` followed by packed configuration/calibration records (`89 7e 01 00 02 0a 0a ...`).
  - `0x00FCBCC8` (`780` B): second parameter table (`02 00 00 00 00 03 28 20 ...`).
  - `0x00FCBFF8` (`2` B): trailing 16-bit tag/checksum `0xCBBA`.
- **Verified Runtime Access Pattern**: Application code reads `BV6N-14C095-AS` using 23-bit global addressing (`GPAGE = 0x7F`):
  - `0x7AFE97` (`EB:BE97`): `MOVB #0x7F, 0x10; GLDAB 0x3217` -> reads `0x7F3217` (`0x00FCB217`).
  - `0x7B0D61` (`EC:8D61`): `MOVB #0x7F, 0x10; GLDAB 0x3FCF, IX` -> reads `0x7F3FCF + IX` (`0x00FCBFCF + IX`).
- **Verified M42 Turn Signal & Comfort-Blink Calibrations (`CONFIRMED`, see [body_app_features.md](body_app_features.md))**:
  - `0x7F:0x3019` (`0x00FCB019`, stock `0x7E`, bit 5 = `0x20`): Comfort (lane-change) turn signal enable flag (`DD:90AE`, `DD:91F1`).
  - `0x7F:0x3190` / `0x3191` (`0x00FCB190` / `91`, stock `0x23` / `0x2D`, `×10`): Normal flash `350 ms` ON / `450 ms` OFF (`800 ms` cycle, `DD:A54A`/`A540` & `DD:94CF`/`94D9`).
  - `0x7F:0x3192` / `0x3193` (`0x00FCB192` / `93`, stock `0x14` / `0x0F`, `×10`): Bulb-outage fast flash `200 ms` ON / `150 ms` OFF (`350 ms` cycle, `DD:9468`/`9472`).
  - `0x7F:0x319B` (`0x00FCB19B`, stock `0x07`, `×100`): Maximum stalk tap hold duration `700 ms` (`DD:A515`).
  - `0x7F:0x319C` (`0x00FCB19C`, stock `0x05`, `×20`): Minimum stalk tap debounce `100 ms` (`DD:A50B`).
  - `0x7F:0x319D` (`0x00FCB19D`, stock `0x0A`, `×100`): Post-opposite-cancel cooldown `1000 ms` (`DD:A51F`).
  - `0x7F:0x319E` (`0x00FCB19E`, stock `0x03`): Comfort turn signal blink count (`3` blinks, `DD:917D..9186` -> `0x656B = count * (T_on + T_off)`; see [patches/comfort_turn_signal_count_14c095.asm](../patches/comfort_turn_signal_count_14c095.asm) and [patches/comfort_turn_signal_count_14c094.asm](../patches/comfort_turn_signal_count_14c094.asm)).

### 3.2 `PPAGE 0xF4` Far Pointer & Calibration Tables (`0x00F48000` / `0x7D0000`)
- `0x7D0000`–`0x7D1255` (`PPAGE 0xF4`, `GPAGE = 0x7D`) stores 24-bit paged function pointers (`<PPAGE> <HI> <LO>`, e.g., `E9:B7FF`, `E9:BD95`, `E9:BE99`, `E8:82BE`) and metadata records accessed via `GPAGE = 0x7D` (seen in `FUN_7ae2b1` at `EB:A2C3`: `MOVB #0x7D, 0x10; GLDX 0x124C`).
- `0x7D1300`–`0x7D3FFF` (`0x2D00` B) stores separate lookup/calibration tables.
