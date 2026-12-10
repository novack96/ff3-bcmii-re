# BCMii Boot Sequence, Interrupt Vectors & RAM Map (`BV6N-14C094-AS`)

## 1. Bootloader Boundary & Fixed Flash (`PPAGE 0xFF`)

- **Application Fixed Upper Flash**: `0x00FF8000`–`0x00FFABFB` (`0x7FC000`–`0x7FEBFB` in Ghidra, logical CPU `0xC000`–`0xEBFB`).
- **Protected Bootloader Flash**: `0x00FFAC00`–`0x00FFBFFF` (`0x7FEC00`–`0x7FFFFF` in Ghidra, logical CPU `0xEC00`–`0xFFFF`). Not present in `BV6N-14C094-AS.VBF` and excluded from its `erase` list.
- **Bootloader ROM Calls**: Application routines in paged flash reference bootloader addresses `0x7FED0B` (`ED0B`, from `FUN_79e497`), `0x7FED16` (`ED16`, from `FUN_79e497`), and `0x7FED34` (`ED34`, from `FUN_7bb597`).

---

## 2. Reset & Startup Call Chain

1. **`Reset_Entry` (`0x7FC24E` / `FF:C24E`)** — Target of trampoline entries `0`, `1`, `2`:
   - Writes `MMCCTL1` (`0x0013`) = `0x0F`, clears `0x3FFE`, jumps (`JMP 0xc258`) to `Reset_Init_Main`.
2. **`Reset_Init_Main` (`0x7FC258` / `FF:C258`)**:
   - Initializes stack pointer: `LDS #0x1100` (inside `RPAGE 0xF9`, i.e., `0x0F9100`).
   - Writes `MMCCTL1` (`0x0013`) = `0x0F` and `RPAGE` (`0x0016`) = `0xF9`.
   - Calls `CALL 0xC1F0, 0x00` (`_Startup_CopyDown`).
   - Calls `CALL 0x93A6, 0xD6` (`0x7593A6` / `D6:93A6`, application `main`).
3. **`_Startup_CopyDown` (`0x7FC1F0` / `FF:C1F0`)**:
   - Reads the 8-entry BSS zero-out table at `0x7FC26B`/`0x7FC26D` (`FF:C26B`/`FF:C26D`, 5 bytes/entry: `GPAGE`, `dest16`, `size16`) and clears each region via `GSTD`/`GSTAA`.
   - Sets **`PPAGE` (`0x0015`, MC9S12XE)** from `0x7FC26F` (`0xD4`) (note: `DIRECT` is `0x0011` and stays `0x00`) and processes the 72 initialized RAM copy-down records starting at `D4:9986` (`0x751986`, pointer at `0x7FC270`), terminated by `0x0000` at `D4:B37D`.
4. **Application `main` (`0x7593A6` / `D6:93A6`)**:
   - Calls `CALL 0xA192, 0xEB` (`FUN_7ae192`, OS/interrupt/MPU init: writes `0x001E` = `0x80`, initializes hardware via `EB:A661`, `EB:A1B3`, loops `EB:A1DB` 127 times, calls `EA:9E5F` MPU setup, enables interrupts `CLI`).
   - Calls `JSR 0xD721` (`StartOS` at `0x7FD721` / `FF:D721`, OSEK/VDX OS kernel; see [fixed_upper_flash_re.md](fixed_upper_flash_re.md)).

---

## 3. Interrupt Vector Trampoline Table (`0x7FC000`–`0x7FC1EE`)

The bootloader forwards MC9S12XEP768 hardware interrupt vectors (`0xFFFE` descending by 2) to a **99-entry, 5-byte-stride** table starting at `0xC000` (`0x7FC000`). Each entry is `06 <addr16> 00 00` (`JMP addr16` + 2 zero bytes), mapping index $i$ to hardware vector `0xFFFE - 2*i`:

| Index | Trampoline (`FF:`) | HW Vector | Target (`FF:`) | Role / Handler Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `0..2` | `0xC000..0xC00A` | `0xFFFE..0xFFFA` | `0xC24E` | Reset, Clock Monitor Reset, COP Reset -> `Reset_Entry` |
| `3` | `0xC00F` | `0xFFF8` | `0xE858` | Unimplemented Instruction Trap -> saves `PPAGE/EPAGE/GPAGE/RPAGE`, calls `EB:A29C` (`BGND` trap) |
| `4` | `0xC014` | `0xFFF6` | `0xD653` | **`SWI` OSEK Context Switch (`osSwiDispatchISR`)** — saves `PPAGE/EPAGE/GPAGE/RPAGE`, `CLI`, saves `SP` to `0x6D43` (RAM `0x0FED43`), indexes `osTaskSP` (`0x6D48`) by `osCurTask` (`0x6D38`), dispatches via `[0xCC13, IY]` |
| `5` | `0xC019` | `0xFFF4` | `0xE83B` | `XIRQ` wrapper -> calls `EB:A636` / `EB:A29C` (see [vectors.json](../disasm/vectors.json)) |
| `6` | `0xC01E` | `0xFFF2` | `0xE81E` | `IRQ` -> `CALL 0xA636, 0xEB` |
| `7` | `0xC023` | `0xFFF0` | `0xE801` | `RTI` (Real-Time Interrupt) -> `CALL 0xA62B, 0xEB` |
| `8..15` | `0xC028..0xC04B` | `0xFFEE..0xFFE0` | `0xE7C7..0xE6FC` | ECT Channels 0..7 -> `EB:A61D..EB:A5D3` |
| `20..25` | `0xC064..0xC07D` | `0xFFD6..0xFFCC` | `0xE66B..0xE5DA` | SCI0/1, ATD0, Port J -> `EB:A5C5..EB:A511` |
| `26` | `0xC082` | `0xFFCA` | `0xD2EB` | Direct fixed-flash handler calling `0xD171`, `0xD482` |
| `28..30` | `0xC08C..0xC096` | `0xFFC6..0xFFC2` | `0xE5A0..0xE566` | CRG PLL Lock / Self-Clock Mode -> `EB:A50C..EB:A501` |
| `34` | `0xC0AA` | `0xFFBA` | `0xE4F2` | Flash controller -> `CALL 0xA652, 0xEB` |
| `36..37` | `0xC0B4..0xC0B9` | `0xFFB6..0xFFB4` | `0xE4B8..0xE49B` | CAN0 Wake-up & CAN0 Errors (`CAN0 RX/TX` at `38..39` point to `BGND` because routed to XGATE) |
| `40..41` | `0xC0C8..0xC0CD` | `0xFFAE..0xFFAC` | `0xE444..0xE427` | CAN1 Wake-up & CAN1 Errors (`CAN1 RX/TX` routed to XGATE) |
| `44..45` | `0xC0DC..0xC0E1` | `0xFFA6..0xFFA4` | `0xE3D0..0xE3B3` | CAN2 Wake-up & CAN2 Errors (`CAN2 RX/TX` routed to XGATE) |
| `58..61` | `0xC122..0xC131` | `0xFF8A..0xFF84` | `0xE23A..0xE1E3` | IIC / PWM / TIM -> `EB:A49D..EB:A457` |
| `65..78` | `0xC145..0xC186` | `0xFF7C..0xFF62` | `0xE16F..0xE0DE` | PIT channels & XGATE Software Trigger handlers (`Vect[74]` `0xFF6A` -> `0xDF9F`/`0xDFF6`/`0xDFD9`) |
| `81` | `0xC195` | `0xFF5C` | `0xE7E4` | Periodic / PIM interrupt -> `CALL 0xA626, 0xEB` |
| `82..94, 97` | `0xC19A..0xC1E5` | `0xFF5A..0xFF3C` | `0xDF65` | Unused vectors -> `EB:A29C` (`BGND; RTC`) |
| `95..96` | `0xC1DB..0xC1E0` | `0xFF40..0xFF3E` | `0xDF9F..0xDF82` | MPU / Low-voltage / Spurious -> `EB:A2A3`, `EB:A29E` (`BSET 0x114, 0x80`) |

All 99 entries are exported in [vectors.json](../disasm/vectors.json) and disassembled in [fixed_FF_C000.asm](../disasm/fixed_FF_C000.asm).

---

## 4. RAM Layout Recovered from `_Startup_CopyDown`

All 8 BSS zero-fill descriptors (`0x7FC272`, `GPAGE = 0x0F`, `RPAGE 0xF8..0xFF`) cover:

| `GPAGE` | Global Range | `RPAGE` | Size | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x0F` | `0x0F8000`–`0x0F8FB1` | `0xF8` | 4,018 B | Zeroed then populated by Copy-Down `[20]` (`D4:9E37`) |
| `0x0F` | `0x0F9100`–`0x0F9FFF` | `0xF9` | 3,840 B | BSS + initialized globals (`SP` initialized at `0x1100` -> `0x0F9100`, 256 B stack below `0x0F9100`) |
| `0x0F` | `0x0FB200`–`0x0FBEFB` | `0xFB` | 3,324 B | BSS + 15 initialized structs (`D4:998B..D4:9CC4`) |
| `0x0F` | `0x0FC000`–`0x0FCFFF` | `0xFC` | 4,096 B | Full 4 KB BSS bank |
| `0x0F` | `0x0FD002`–`0x0FF207` | `0xFD`–`0xFF` | 8,710 B | Spanning `RPAGE 0xFD`, fixed `0xFE` (`0x2000..0x2FFF`), and fixed `0xFF` (`0x3000..0x3FFF`) |
| `0x0F` | `0x0FFA04`–`0x0FFA6F` | `0xFF` | 108 B | Fixed RAM globals |
| `0x0F` | `0x0FFC00`–`0x0FFC3D` | `0xFF` | 62 B | Fixed RAM globals |
| `0x0F` | `0x0FFC40`–`0x0FFF1B` | `0xFF` | 732 B | Fixed RAM globals |

Total initialized copy-down payload in `PPAGE 0xD4` (`D4:9986..D4:B37C`): **72 records** (`D4:998B..D4:B30C`), terminated by `0x0000` at `D4:B37D`.
