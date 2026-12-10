# Fixed Upper Flash (`PPAGE 0xFF`) & XGATE Reverse Engineering (`BV6N-14C094-AS`)

This document indexes the human-readable C reconstruction of [decompiled_fixed.c](../disasm/decompiled_fixed.c) (all `159` Ghidra-exported functions, plus `8` previously undisassembled OSEK API routines and `5` decomposed XGATE CAN functions) located under `src/`.

## 1. Key MC9S12XEP768 Memory-Map & Ghidra Corrections

1. **`MMCCTL1` (`0x0013`) = `0x0F` Remaps Local `0x4000..0x7FFF` to Internal RAM**:
   - `Reset_Entry` (`0x7FC24E`) and `Reset_Init_Main` (`0x7FC258`) write `0x0F` (`RAMHM=1, EROMON=1, ROMHM=1, ROMON=1`) to `MMCCTL1`.
   - With `ROMHM=1` + `RAMHM=1`, CPU local `0x4000..0x7FFF` maps to **writable internal RAM `0x0FC000..0x0FFFFF` (`RPAGE 0xFC..0xFF`)**, not `PPAGE 0xFD` flash.
   - Consequently, OSEK RTOS globals at `0x6D38..0x7142` live in RAM (`0x0FED38..0x0FF142`), and shared XGATE/S12X mailboxes at S12X `0x7C00..0x7C3D` alias XGATE `0xFC00..0xFC3D` (`0x0FFC00..0x0FFC3D`). Flash `PPAGE 0xFD` code (e.g., `memset` at `0x7F421A`) is invoked via the paged window (`CALL 0x821A, 0xFD`).
   - Ghidra's default `HCS-12X:BE:24:default` profile assumes `ROMHM=0`, which caused `decompiled_fixed.c` to label `0x6D38..0x7142` as Flash `DAT_7f6d38..DAT_7f7142`.
2. **`0x0015` is `PPAGE` (Not `DIRECT`)**:
   - On MC9S12XE (`S12XMMC`), `PPAGE` is at `0x0015` (relocated from `0x0030` on S12), while `DIRECT` is at `0x0011` and remains `0x00`.
   - Every `DAT_000015` save/restore in `_Startup_CopyDown`, `osTickISR`, `osSwiDispatchISR`, and the 81 ISR wrappers is saving/restoring `PPAGE`.
3. **Signed Negative Indexed Offsets (`-0x33xx`)**:
   - Ghidra printed unsigned 16-bit indexed flash addresses in `PPAGE 0xFF` as negative offsets (`-0x33ED` = `0xCC13`, `-0x33E4` = `0xCC1C`, `-0x33DE` = `0xCC22`, `-0x3366` = `0xCC9A`, `-0x3360` = `0xCCA0`, `-0x335A` = `0xCCA6`, `-0x3358` = `0xCCA8`).
4. **Bootloader Trampoline Table (`0xC000..0xC1EA`) Non-Linear Shift Past Index 63**:
   - Indices `0..63` map linearly as `HW = 0xFFFE - 2*index` (`Reset`..`SCI7`).
   - Past index 63, the bootloader skips reserved `0xFF7C` and moves `API` (`0xFF7E`) to index `81`: indices `65..68` map `PIT0..3` (`0xFF7A..0xFF74`), indices `69..76` map `XGATE SWT0..7` (`0xFF72..0xFF64`), and indices `77..80` map `PIT4..7` (`0xFF5E..0xFF58`). Confirmed by `INT_CFDATA` ROM table `0xFF:CC28..CC99`, `EA:9E08` XGATE routing, `PITTF`/`XGSWT` bit writes in `page_EB.asm`, and `xg_can_rx_isr`'s `0x64` offset formula.

---

## 2. Human-Readable C Reconstruction (`src/`)

All files compile cleanly with `gcc -fsyntax-only -Wall -Wextra -std=c99 -Isrc` and preserve 1-to-1 symbol/address cross-references to [decompiled_fixed.c](../disasm/decompiled_fixed.c):

| File | Coverage (`decompiled_fixed.c`) | Subsystem |
| :--- | :--- | :--- |
| [mc9s12xep768_regs.h](../src/mc9s12xep768_regs.h) | Hardware definitions | MC9S12XEP768 `MMC`, `CRG`, `ECT`, `FTM`, `MPU`, `INT`, `MSCAN0..2`, `PIT`, `XGATE` registers & CPU intrinsics |
| [bcm_fixed_upper.h](../src/bcm_fixed_upper.h) | Shared types & tables | Startup descriptors, OSEK RAM/ROM maps (`0x6D38..0x7142`, `0xCC10..0xCCA9`), CodeWarrior runtime prototypes, Volcano CAN structs |
| [bcm_startup.c](../src/bcm_startup.c) | 3 functions (`0x7FC1F0`–`0x7FC258`) | `Reset_Entry`, `Reset_Init_Main`, `_Startup_CopyDown` (8 BSS + 72 CopyDown records incl. XGATE RAM `0x0F8000..0x0F8FB1`) |
| [bcm_osek_rtos.c](../src/bcm_osek_rtos.c) | 13 Ghidra + 8 recovered APIs (`0x7FD0C2`–`0x7FD830`) | **OSEK/VDX OS (ECC1+BCC1)** with ORTI `SERVICETRACE`, ECT Modulus tick (`ISR_Vect26_D2EB`), `SWI` dispatcher (`ISR_Vect04_D653`), `StartOS`, plus recovered `SetRelAlarm`, `ClearEvent`, `WaitEvent`, `GetResource`, `ReleaseResource`, `TerminateTask` |
| [bcm_cw_runtime.c](../src/bcm_cw_runtime.c) | 61 functions (`0x7FD831`–`0x7FDEE2`) | **Freescale/Metrowerks CodeWarrior HCS12X C Runtime**: IEEE-754 `float` math (`_FADD`/`_FSUB`/`_FMUL`/`_FDIV`/`_FNEG`/`_FCMP`/`modff`/`frexpf`/`ldexpf`/`_LTOF`/`_ULTOF`/`_FTOL`), 32-bit integer arithmetic (`_LADD`/`_LCMP`/`_LMUL`/`_LDIV*`/`_LMOD*`), 7 `switch` dispatchers, `_CALL_IND`, `_FAR_PTR_CMP`, `_GLOBAL_TO_LOGICAL`/`_LOGICAL_TO_GLOBAL` |
| [bcm_isr_wrappers.c](../src/bcm_isr_wrappers.c) | 81 functions (`0x7FDF48`–`0x7FE858`) | All 81 identical 29-byte Category-1 ISR wrappers (`save PPAGE/EPAGE/GPAGE/RPAGE -> CALL EB:xxxx -> restore -> RTI`): 42 active handlers, 4 `RTC` no-ops, 35 `BGND` trap stubs |
| [bcm_xgate_can.c](../src/bcm_xgate_can.c) | `XGATE_Code_Start` (`0x784400`–`0x784936`) | **Volcano CAN TX/RX XGATE Engine** decomposed into 5 functions (`xg_find_first_set_bit_256`, `xg_can_abort_lowest_prio_tx_buf`, `xg_can_tx_schedule`, `xg_can_tx_isr`, `xg_can_rx_isr`) + 3-controller descriptor table (`0x784912..0x784936`) |
