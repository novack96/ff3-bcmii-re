# BCMii Unified Struct Catalog, Cast Minimization & Ghidra Type Recovery (`BV6N-14C094-AS`)

> Consolidates all recovered C99 data structures into [src/bcm_structs.h](../src/bcm_structs.h) (automatically included by [src/bcm_fixed_upper.h](../src/bcm_fixed_upper.h)), registers matching `/BCMii` types inside Ghidra via [ApplyBcmStructs.java](../tools/ghidra_scripts/ApplyBcmStructs.java), and extends [ExportDecompiledByList.java](../tools/ghidra_scripts/ExportDecompiledByList.java) with decompiler cleanup options and struct-discovery hints.

*(REA MCP boundary: REA's `open_binary` does not support HCS12X paged VBF images and its Ghidra provider starts under JDK 8; all native type recovery and Ghidra database updates below were executed directly via Ghidra 12.2 headless under `JAVA_HOME=/usr/lib/jvm/java-27-openjdk`.)*

---

## 1. Consolidated Struct Catalog (`src/bcm_structs.h` + `src/bcm_fixed_upper.h` + `src/mc9s12xep768_regs.h`)

All on-target structures use 1-byte packing (`#pragma pack(push, 1)`) matching Freescale/Metrowerks CodeWarrior HCS12X layout rules, with 25 compile-time `BCM_STATIC_ASSERT` size checks in [src/bcm_structs.h](../src/bcm_structs.h).

### 1.1 Boot, CRG/PLL & AUTOSAR DET (`CONFIRMED`)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `crg_clock_mode_entry_t` | 5 B | `FF:C652` / `0x7FC652` (`[3]`) | PLL mode table (`use_pll`, `pllctl`, `synr`, `refdv`, `postdiv`) |
| `crg_mcu_cfg_t` | 15 B (target) | `FF:C661` / `0x7FC661` | AUTOSAR `Mcu_ConfigType` (`num_clock_modes=3`, `clock_modes`) |
| `crg_driver_ram_t` | 8 B | `0x4294` / `0x0FC294` | `cfg_ptr` (`cw_far_ptr_t`), `reset_crgflg`, cached `pllctl`/`synr`/`refdv`/`postdiv` |
| `det_error_record_t` | 5 B | `0x5774` / `0x0FD774` | AUTOSAR `Det_ReportError` latch (`module_id`, `instance_id`, `api_id`, `error_id`) |

### 1.2 Scheduler, Task 1, BIST, OS Trace & Fault Ring (`CONFIRMED` / `INFERRED`)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `sched_timeslice_slot_t` | 7 B | `0x36B6` / `0x0FF6B6` (`[11]`) | 10 ms timeslice table (`addr16`, `ppage`, `period`, `init_phase`, `countdown`, `state`) |
| `sched_lifecycle_ctx_t` | 25 B | `0x4507` / `0x0FC507` | Task 1 lifecycle & 31/32 IIR CPU-load EMA (`lifecycle_state`, `state_ticks`, `idle_window_sum`, `idle_ema_acc`, `cpu_idle_cnt`) |
| `bist_ctx_t` | 2 B | `0x4567` / `0x0FC567` | Periodic BIST state (`step_idx`, `fault_mask`) |
| `os_trace_slot_t` | 58 B | `0x4577` / `0x0FC577` (`[2]`) | OSEK Task 1/2 control-flow stack (`stack[25]`, `depth`, `ok_flag`, `state`, `err_marker`, `err_code`) |
| `fault_log_ring_t` | 36 B | `0x44DA` / `0x0FC4DA` | 16-entry internal fault ring (`count`, `last_fault`, `entries[16]`) |
| `hal_slot_state_t` | 6 B | Referenced by `g_hal_slot0_ptrs` | Mutable HAL slot-0 driver state (`mode`, `phase_a_done`, `tick_cnt`, `retry_cnt`, `err_cb_enable`) |
| `hal_slot_desc_t` | — | `0x4405` array targets | HAL slot-0 callback descriptor (`period_ticks`, `retry_limit`, `fn_stop`, `fn_start`, `fn_err`, `state`) |

### 1.3 Task 1 ↔ Task 2 IPC & ASIL Safety RAM (`CONFIRMED`)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `ipc_snapshot_buf_t` | 25 B | `0x599E` / `0x0FD99E` (and `0x7A05`) | Atomic Task 1 → Task 2 staging snapshot (`escl_rx_*`, `veh_spd_a/b`, `nibble_a/b`, `rc_a/b`, `power_mode`, `porte_shadow`) |
| `task2_safety_ram_t` | 53 B | `0x7A00` / `0x0FFA00` | MPU-isolated Task 2 ASIL safety block (`march_saved_word`, `march_cursor`, `checks_all_ok`, `snap`, `march_fault`, `pats_subfault`, `porte6_gate`, `chk_res[8]`, `rx1_fresh`/`rx2_fresh`) |
| `sigcfg_tx_desc_t` | 11 B | `GPAGE=0x7C` (`0x7C:13B6`/`1AFA`/etc.) | Volcano TX buffer/flag descriptor (`buf_ptr`, `flag0_ptr`, `flag1_ptr`, `bit_mask`, `bit_shift`, `flag0_mask`, `flag1_mask`, `flags`) |

### 1.4 CAN0/1/2 HAL, XGATE Mailbox & Volcano Runtime (`CONFIRMED`)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `mscan_regs_t` | 64 B | `0x0140`/`0x0180`/`0x01C0` | MC9S12XEP768 MSCAN0/1/2 register bank (`ctl0..txtsr`, defined in `mc9s12xep768_regs.h`) |
| `mscan_bus_cfg_t` | 57 B | `0x7C:4D40`/`4DE8`/`4E2C` | SIGCFG MSCAN hardware config (`mscan_base`, `rx_mode`, `rx_count`, `btr0`, `btr1`, `canidac`) |
| `volcano_net_ram_t` | 73 B | Runtime net RAM (`GPAGE=0x7D` ptrs) | Primary Volcano network state (`rx_evt_bitmap[16]`, `notif_bitmap[16]`, `tx_pending_flag`, `mode_change_req`, `active_mode_idx`, `pending_mode_idx`) |
| `volcano_sub_ram_t` | 90 B | Runtime sub-net RAM | Sub-network staging (`rx_payload[8]`, `evt_bitmap[16]`, `ctrl_state_56`, `evt_counter_59`) |
| `xg_shared_mbox_ram_t` | 4 B | `0x7C00` / `0x0FFC00` | XGATE → S12X shared CAN mailbox header (`mbox0_idx`, `mbox0_flag`, `mbox1_idx`, `mbox1_flag`) |
| `can_rx_payload_bank_t` | 112 B | `0x4348` / `0x0FC348` | 14 × 8-byte unpacked CAN RX payload staging frames (`frame[14][8]`) |
| `rx_flag_poll_entry_t` | 7 B | `E9:93FC` table | ROM descriptor for RX flag polling (`sig_ctrl_off`, `flag_ram_addr`, `flag_mask`, `shadow_ram_addr`) |
| `rx_frame_poll_entry_t` | 13 B | `E9:96D3` tables | ROM descriptor for RX flag polling & 8-byte unpack (`ready_ram_addr`, `sigcfg_off`, `dst_buf_addr`) |

### 1.5 ISO-TP, UDS Server, 246-DTC DEM & Signal Engine (`CONFIRMED`)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `uds_pdu_desc_t` | 14 B | `0x1F56`/`1F64`/`1F72`/`1F80` (`0x0F9F56..80`) | UDS/ISO-TP PDU buffer (`data_ptr`, `len`, `cap`, `pending`, `meta_addr`, `rx_notify`, `bus_busy`, `result`) |
| `isotp_frame_t` | 14 B | `0x3951` / `0x3972` (`0x0FF951`/`72`) | Decoded ISO 15765-2 CAN frame (`data[8]`, `pci`, `pci_type`, `pci_low`, `ff_len`, `cf_sn`) |
| `isotp_timer_ctx_t` | 17 B | `0x3919` / `0x0FF919` | ISO-TP flow-control & N_As/N_Bs/N_Cr timers (`fc_tx_pending`, `wait_fc_active`, `bs_counter`, `tx_deadline`, `rx_deadline`, `cf_deadline`, `tp_active`) |
| `dem_dtc_event_slot_t` | 4 B | Logical record | Logical DEM event record (`cmd`, `dtc_idx`, `param`) |
| `dem_dtc_event_queue_t` | 15 B | `0x4FE3` / `0x0FCFE3` | 5-slot SoA DEM DTC ring (`cmd[5]`, `arg[5]`) |
| `com_sig_debounce_bank_t` | 6 B | `0x3A43` (`0x0FBA43` HW) | 6-channel 1 s signal debounce counters (`ch_cnt[6]`) |
| `com_sig_channel_ram_t` | 4 B | `0x3A4C..0x3CF9` (`156` ch) | Per-channel monitor RAM (`state[3]`, `bitflags`) |
| `com_sig_refresh_ctx_t` | 10 B | `0x3CFA` / `0x0FFCFA` | Cadence refresh latches & warmup state (`refresh_active`, `refresh_20ms`/`200ms_a`/`200ms_b`/`2000ms`, `ign_ctr_shadow`, `warmup_ticks`, `dtc_7d_status`, `dtc_7f_status`) |

### 1.6 HS-CAN Supervision & Redundant Speed Monitor (`CONFIRMED` layout / `INFERRED` role labels)

| Struct Type | Size | Confirmed Address (CPU / Ghidra) | Role & Key Members |
| :--- | ---: | :--- | :--- |
| `can_mon_flag_cfg_t` | — | ROM tables (`g_can_mon_{a,b,c}_flags`) | Typed polling entry (`rx_flag_byte`, `bit_idx`, `*tmr_ms`, `*lim_ms`, `*reload_ms`, `*out_byte`, `out_mask`, `*clr_on_to_ms`) |
| `can_mon_a_ram_t` | 140 B | `0x5CB7` / `0x0FDCB7` | Group A (`M66`, CCC `0xED61`) calibrations, 10 RX flag limits/timers, sub-SM timers, and state bytes |
| `can_mon_b_ram_t` | 130 B | `0x5C33` / `0x0FDC33` | Group B (`M69`, CCC `0xED18`) calibrations, 7 RX flag limits/timers, sub-SM timers, and state bytes |
| `can_mon_c_ram_t` | 152 B | `0x5B99` / `0x0FDB99` | Group C (`M68`, CCC `0xEDC1`) calibrations, 10 RX flag limits/timers, sub-SM timers, and state bytes |
| `rmon_ch_a_tuple_t` | 5 B | `0x121A` / `0x0F921A` | Redundant speed Ch A CAN tuple (`sig_status`, `speed_b0`, `speed_b1`, `checksum`, `rolling_cnt`) |
| `rmon_ch_b_tuple_t` | 5 B | `0x121F` / `0x0F921F` | Redundant speed Ch B CAN tuple (`speed_b0`, `speed_b1`, `sig_status`, `checksum`, `rolling_cnt`) |
| `rmon_fault_counters_t` | 5 B | `0x1467` / `0x0F9467` | Up/down +2/-1 fault counters (`chk_a_cnt`, `roll_a_cnt`, `reserved_1469`, `chk_b_cnt`, `roll_b_cnt`) |
| `rmon_state_ram_t` | 50 B | `0x6C0E` / `0x0FEC0E` | Redundant speed monitor state (`sig_1411_x2`, limits, timers, `samp_1240`/`121a`/`1221`, `prev_cnt_a/b`, `state_a/b`, `hist_flags`) |

*(Plus the 12 pre-existing `PPAGE 0xFF`/XGATE structs in [src/bcm_fixed_upper.h](../src/bcm_fixed_upper.h): `bss_zero_desc_t`, `copydown_rec_t`, `os_far_entry_t`, `cw_unpacked_f32_t`, `cw_far_ptr_t`, `cw_far_fn_t`, `xg_can_tx_frame_desc_t`, `xg_can_rx_frame_desc_t`, `xg_volcano_mode_entry_t`, `xg_s12_rx_mbox_t`, `xg_sigcfg_ctrl_t`, `xg_can_ctrl_desc_t`.)*

---

## 2. Type-Cast Minimization Results (`gcc -fsyntax-only -Wall -Wextra -std=c99 -Isrc`)

All **13** `src/*.c` files compile cleanly with **0 warnings and 0 errors** and **0 remaining local duplicate structs**:

| Source File | Baseline Casts | Post-Refactor Casts | Notes |
| :--- | ---: | ---: | :--- |
| [src/bcm_can_supervision.c](../src/bcm_can_supervision.c) | 479 | **8** | Replaced 200+ raw `#define`s & cast-heavy flag tables with `can_mon_{a,b,c}_ram_t`, `rmon_*`, and typed `can_mon_flag_cfg_t` pointers |
| [src/bcm_can_hal.c](../src/bcm_can_hal.c) | 237 | **9** | Removed 6 duplicate structs; added typed RAM/SIGCFG helpers + `xg_shared_mbox_ram_t` / `can_rx_payload_bank_t` |
| [src/bcm_com_nm.c](../src/bcm_com_nm.c) | 61 | **9** | Removed 3 duplicate structs; adopted `dem_dtc_event_queue_t` and signed-matching session constants |
| [src/bcm_task2_safety.c](../src/bcm_task2_safety.c) | 42 | **0** | Adopted `task2_safety_ram_t` + `ipc_snapshot_buf_t` + typed `volatile uint8_t *` helper signatures |
| [src/bcm_hw_init.c](../src/bcm_hw_init.c) | 27 | **0** | Adopted `crg_driver_ram_t`, `det_error_record_t`, `task2_safety_ram_t`, and `BCM_ROM_PTR` indexing |
| [src/bcm_scheduler_task1.c](../src/bcm_scheduler_task1.c) | 14 | **8** | Adopted `sched_lifecycle_ctx_t`, `bist_ctx_t`, `fault_log_ring_t`; remaining 8 are `(void)` silencers & 2 signed `task_id` checks |
| [src/bcm_app_com_dispatch.c](../src/bcm_app_com_dispatch.c) | 7 | **0** | Removed all redundant `(uint8_t)` / `(uint8_t *)` / `(void)` casts |
| [src/bcm_com_signals.c](../src/bcm_com_signals.c) | 5 | **0** | Adopted `com_sig_debounce_bank_t`, `com_sig_channel_ram_t`, `com_sig_refresh_ctx_t` |
| **Refactored 8 `.c` subtotal** | **872** | **34** | **96.1% reduction** across the 8 refactored application/comms modules |
| Pre-existing `src/` files + headers | 164 | **166** | Untouched `bcm_cw_runtime.c` (95), `bcm_xgate_can.c` (31), `bcm_osek_rtos.c` (18), `bcm_startup.c` (12), headers (10) |
| **Total across `src/*.[ch]`** | **1,036** | **200** | **80.7% overall reduction** (`local_structs=0` across all 13 `.c` files) |

---

## 3. Ghidra Headless Script Improvements

1. **[ApplyBcmStructs.java](../tools/ghidra_scripts/ApplyBcmStructs.java)**:
   - Registers **31** `/BCMii` data types in Ghidra's `DataTypeManager` and applies **32** instances across `IO_REGISTERS` (`MSCAN0..2` @ `0x000140..0x0001C0`), `PPAGE 0xFF` ROM (`0x7FC652..0x7FC661`), `RAM_PAGED` (`0x0F921A..0x0F9F80`, `0x0FC294..0x0FDCB7`), `RAM_FIXED_FE` (`0x0FEC0E`), and `RAM_FIXED_FF` (`0x0FF6B6..0x0FFCFA` matching Ghidra `HCS_HC12.sinc` `isRpage_FF` mapping for CPU `0x3000..0x3FFF`).
   - Run command:
     ```bash
     JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
       ./ghidra_proj BCMii_BV6N_14C094_AS -process FLASH_PFF_8000.bin -noanalysis \
       -scriptPath ./tools/ghidra_scripts -postScript ApplyBcmStructs.java
     ```
2. **[ExportDecompiledByList.java](../tools/ghidra_scripts/ExportDecompiledByList.java)**:
   - Configures `DecompileOptions` (`setEliminateUnreachable(true)`, `setPredicate(true)`, `setInferConstantPointers(true)`, and optional 3rd CLI arg `--no-casts` calling `setNoCastPrint(true)`).
   - Automatically generates a companion `<group>_struct_hints.txt` file reporting `RAMHM=1` aliased `0x7F4xxx..0x7F7xxx` references (mapped to `local 0x4xxx..0x7xxx` and physical `0x0FCxxx..0x0FFxxx`), contiguous `DAT_xxxxxx` global clusters, repeated pointer+offset dereferences, and per-function cast density.
