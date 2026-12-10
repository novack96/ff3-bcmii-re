# BCMii Secondary Bootloader (SBL) & Integrity Trailer Analysis

## 1. SBL Identification for MY2012 Focus MK3 BCMii (`MC9S12XEP768`)

Triage of `*-14C097-*.vbf` Secondary Bootloaders (`ecu_address = 0x726`, CAN_HS):

| File | `vbf_version` | `call` Entry | Size (VBF / Payload) | Target Platform | Compatible with `BV6N-14C094-AS`? |
| --- | --- | --- | --- | --- | --- |
| `BV6N-14C097-AC.vbf` | `2.3` | `0x00001100` | `8,460` B / `7,448` B | Focus MK3 MC9S12XEP768 BCMii | **Yes (latest revision — use this)** |
| `BV6N-14C097-AB.vbf` | `2.3` | `0x00001100` | `8,437` B / `7,425` B | Focus MK3 MC9S12XEP768 BCMii | Yes (earlier revision; `-23` B vs `AC`) |
| `AV6N-14C097-AB.vbf` / `AB39-14C097-AA.vbf` | `2.3` | `0x00001100` | `8,437` B / `8,460` B | MC9S12XEP768 BCMii sibling | Same MCU family; prefer `BV6N-14C097-AC` |
| `DV6T` / `F1DT` / `F1FT` / `GV6T-14C097-*` | `2.3` | `0x40002000` | `14,740` B | Focus MK3.5 PowerPC/MPC56xx BCMii | **No** (wrong MCU architecture) |
| `6G9T` / `7G9T` / `AG9T` / `BG9T-14C097-*` | `2.1`–`2.2` | `0x00000410` | `12,212`–`12,607` B | Mondeo/S-Max M32C/Renesas BCM | **No** |
| `6C1T` / `CC1T-14C097-*` | `2.1`–`2.3` | `0x00000000` | `2,108`–`2,114` B | Transit BCM | **No** |

Also inspected: `BV6N-14C403-BA.vbf` (`sw_part_type = SIGCFG`, `64,962` payload bytes across `PPAGE 0xE0` and `0xF0..0xF3`, Volcano 5.54 signal configuration, `CRC-32 = 0xAF2B7D1C`), which ends with an 8-byte trailer `58d8fe3c0ba86be5` at `0x00F3A938..0x00F3A93F`.

### `BV6N-14C097-AC` Memory Map & Ghidra Import

The SBL loads into MC9S12XEP768 RAM at logical `0x1000..0x2DE3` (Ghidra `0x0FD000..0x0FEDE3` with `RPAGE = 0xFD`, `PPAGE = 0xFF`, `GPAGE = 0x00`, `XGATE = 0`):

- `blk_00` (`0x1000..0x1017`, `24` B): SBL header/descriptor (`0x1100` entry, `0x1020` init stub, `0x1040` watchdog toggle stub, `0x1388` = `5000`, `0xBABE` magic).
- `blk_01` (`0x1020..0x1032`, `19` B): Direct I/O bit setup (`BSET`/`BCLR` on `0x00..0x07`, `RTS`).
- `blk_02` (`0x1040..0x1046`, `7` B): External watchdog toggle (`LDAB 0x01; EORB #0x01; STAB 0x01; RTS`).
- `blk_03` (`0x1060..0x1061`, `2` B): `RTS; RTS`.
- `blk_04` (`0x1100..0x2DE3`, `7,396` B): SBL code and tables (`0x1100: LDS #0x3F36; JMP 0x2140`).

Disassembly and decompilation (`79` functions) are exported via `tools/ghidra_scripts/SblAnalyzeAndExport.java` to `disasm/sbl_BV6N-14C097-AC.asm` and `disasm/sbl_BV6N-14C097-AC.c`.

---

## 2. SBL Architecture & Primary Bootloader ROM (`0xEC00..0xFFFF`) Delegation

Disassembly of `BV6N-14C097-AC` proves that the SBL is a **RAM-resident CAN/ISO-TP + Flash/EEPROM driver shell** and contains **no CRC, hash, signature, or flash-trailer verification code itself**:

- **MC9S12XEP768 FTM (P-Flash / D-Flash) driver** (`0x12C3..0x18E1`): Directly drives flash controller registers `0x0100..0x010B` (`FCLKDIV`, `FCCOBIX`, `FSTAT`, `FCCOBHI`/`FCCOBLO`).
- **ISO-TP (ISO 15765-2) CAN transport layer** (`0x1C1D..0x1EA5`, `0x260A..0x2D0C`): Uses RAM ring buffers at `0x0F:B000` / `0x0F:C000` and state context at `0x2F3D`.
- **UDS `SID 0x2E` (WriteDataByIdentifier)** (`0x2724`): Handled inside the SBL for `0xF1xx` DIDs (`0xF111`, `0xF1A3`, `0xF18C`, `0xF101`, `0xF102`, `0xF191` table at `0x1141..0x116B`), writing via `0x1304`.
- **All other UDS services are delegated to the Primary Bootloader ROM (PBL, `0xEC00..0xFFFF`)** through a function-pointer vtable at **`0xFEC8`**, loaded by `FUN_0fe132` (`0x2132`):

```asm
0x0FE132 [RAM:2132]  CC 2F 3D    LDD #0x2f3d     ; SBL context pointer
0x0FE135 [RAM:2135]  FD 11 3F    LDY 0x113f      ; *(uint16*)0x113F == 0xFEC8 (PBL ROM vtable)
0x0FE138 [RAM:2138]  3D          RTS
```

UDS dispatcher (`FUN_0fe026` at `0x2026`, switch tables at `0x204E` and `0x205B`) dispatches through `[offset, IY]` (`IY = 0xFEC8`):

| UDS SID | Service | SBL Dispatch Site | PBL ROM Vtable Slot |
| --- | --- | --- | --- |
| `0x10` | DiagnosticSessionControl | `0x2077: JSR [0x1C, IY]` | `*(uint16*)0xFEE4` |
| `0x11` | ECUReset | `0x206E: JSR [0x20, IY]` | `*(uint16*)0xFEE8` |
| `0x19` | ReadDTCInformation | `0x20E4: JSR [0x24, IY]` | `*(uint16*)0xFEEC` |
| `0x22` | ReadDataByIdentifier | `0x2089: JSR [0x10, IY]` | `*(uint16*)0xFED8` |
| `0x27` | SecurityAccess | `0x2080: JSR [0x0E, IY]` | `*(uint16*)0xFED6` |
| `0x2E` | WriteDataByIdentifier | `0x208F: JSR 0x2724` | Local SBL handler (D-Flash) |
| `0x31` | RoutineControl (`Erase` / `CheckMemory` / `CheckDependencies`) | `0x2097: JSR [0x12, IY]` | `*(uint16*)0xFEDA` |
| `0x34` / `0x35` | RequestDownload / RequestUpload | `0x20A5: JSR [0x06, IY]` | `*(uint16*)0xFECE` |
| `0x36` | TransferData | `0x20B9: JSR [0x02, IY]` | `*(uint16*)0xFECA` |
| `0x37` | RequestTransferExit | `0x20C1: JSR [0x16, IY]` | `*(uint16*)0xFEDE` |
| `0x3E` | TesterPresent | `0x20DC: JSR [0x1E, IY]` | `*(uint16*)0xFEE6` |

### Key Difference in `BV6N-14C097-AC` vs `BV6N-14C097-AB`

Immediately after `SID 0x37` (`RequestTransferExit`) returns from `JSR [0x16, IY]`, `BV6N-14C097-AC` inserts a call (`0x20C5..0x20D8`):
`LDD #0x3D2B; JSR 0x19FF` (`FUN_0fd9ff`), which checks `*(uint16*)0xF014 == 0x11A5` and invokes PBL ROM hook `*(uint16*)0xF016`, storing the result in `0x2F61`. Similarly, `FUN_0fd9a3` (`0x19A3`) checks PBL ROM metadata `0xF018 == 0x3376 && 0xF01A == 0x05`.

---

## 3. Integrity Trailer Verification Verdict

| Region | File / Block | Observed Bytes | Checked by SBL (`14C097-AC`)? | Checked by App (`14C094-AS`)? | Mathematical Check |
| --- | --- | --- | --- | --- | --- |
| `0x00FFABF0..0x00FFABFB` (`12` B) | `BV6N-14C094-AS` blk #46 | `ec72594b 148aa83d cc59531f` | **No** (delegated to PBL ROM `0xFEC8`) | **No** (`0` refs in `disasm/`) | Not plain IEEE CRC-32 (`0x90586997`) |
| `0x00FCBFF8..0x00FCBFF9` (`2` B) | `BV6N-14C095-AS` blk #02 | `cb ba` (`0xCBBA`) | **No** (delegated to PBL ROM `0xFEC8`) | **No** (`0` refs in `disasm/`) | Not any of 12 standard CRC-16s or 16-bit sums |

### Conclusion & Next Step Required Before Live Flashing

- **Neither the SBL (`BV6N-14C097-AC`) nor the application (`BV6N-14C094-AS`) validates these trailers directly.**
- **All UDS `0x31` RoutineControl (`CheckMemory` / `CheckProgrammingDependencies`), `0x37` TransferExit, and boot-time flash-validity checks reside inside the on-chip Primary Bootloader ROM (`0xEC00..0xFFFF`, vtable `0xFEC8`, hook `0xF016`).**
- Because `0xEC00..0xFFFF` is masked/protected in the MCU and not present in any VBF file, verifying whether and how the PBL validates `0x00FFABF0..0x00FFABFB` and `0x00FCBFF8..0x00FCBFF9` requires either:
  1. A **BDM / hardware dump of `0x7FEC00..0x7FFFFF`** from a physical MC9S12XEP768 BCMii module, or
  2. A **bench CAN UDS test** (flashing a single-byte-modified test image on a spare bench BCMii and observing the `0x31` RoutineControl response and post-reset boot behavior).
