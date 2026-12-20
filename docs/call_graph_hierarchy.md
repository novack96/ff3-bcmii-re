# BCMii Top-Down Call Graph Hierarchy (`BV6N-14C094-AS`)

Generated from [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm) and [function_map.json](../disasm/function_map.json) via [build_call_graph.py](../tools/build_call_graph.py). Machine-readable graph: [call_graph.json](../disasm/call_graph.json).

## 1. Reachability Summary (from `app_main` `D6:93A6`)

- **Total functions in BCMii image**: `3305`
- **Reachable top-down from `app_main` (`0x7593A6`) + OSEK Task 0/1/2 + `sched_main_timeslice` slots**: `1168`
- **Remaining functions (`2137`)**: Category-1 ISR bodies (`PPAGE 0xEB`), indirect ROM table / `_CALL_IND` targets (`PPAGE 0xEC..0xFC` UDS/SIGCFG/COM/NVM), and XGATE coprocessor (`E1:8400`).

### Depth Distribution from `app_main`

| Depth | Count | Layer |
| :---: | ---: | :--- |
| 0 | 1 | `app_main` (`D6:93A6`) |
| 1 | 2 | `hw_init_early` (`EB:A192`) + `StartOS` (`FF:D721`) |
| 2 | 12 | CRG/HAL/MPU init + OSEK OS init + Task 0/1/2 entry points |
| 3 | 12 | `sched_main_timeslice`, `bist_task1_dispatcher`, `safety_task2_main`, snapshots, CRG/HAL helpers |
| 4 | 37 | App/HAL/COM slot dispatchers (`E8:B851..BB3C`, `E8:AF7E..B063`, `FD:93D2..94C3`), Task 2 ASIL safety sub-modules, BIST/sys_core helpers |
| 5 | 200 | 75 `body_app` module inits, 74 `body_app` periodic tick entries, comms/HAL slot entries |
| 6 | 600 | Feature core helpers, COM signal accessors, middleware utilities |
| 7 | 251 | Low-level signal/config/runtime leaf helpers |
| 8 | 49 | Deep leaf helpers |
| 9 | 4 | Deepest leaf helpers |

## 2. Top-Down Execution Backbone Hierarchy (Depth 0–4)

Pre-`main` hardware reset chain (already reconstructed in [bcm_startup.c](../src/bcm_startup.c)):
`Reset_Entry` (`FF:C24E`) → `Reset_Init_Main` (`FF:C258`) → `_Startup_CopyDown` (`FF:C1F0`) → `app_main` (`D6:93A6`).

```text
app_main (`D6:93A6` / `0x7593A6`, `entry`)
├─ hw_init_early (`EB:A192` / `0x7AE192`, `init`)
│  ├─ crg_pll_init (`EB:A661` / `0x7AE661`, `mcal_crg`)
│  │  └─ cw_far_ptr_cmp (`FF:DE4F` / `0x7FDE4F`, `rt`) [in src/]
│  ├─ hal_eb_fn_EB_A1B3 (`EB:A1B3` / `0x7AE1B3`, `hal_mcal`)
│  │  ├─ crg_clock_mode_cfg (`EB:A6B9` / `0x7AE6B9`, `mcal_crg`)
│  │  │  ├─ cw_far_ptr_cmp (`FF:DE4F` / `0x7FDE4F`, `rt`) [in src/] *(see above)*
│  │  │  └─ lib_hal_eb_fn_EB_A887 (`EB:A887` / `0x7AE887`, `hal_mcal`)
│  │  ├─ crg_drv_D7_BF1D (`D7:BF1D` / `0x75FF1D`, `mcal_crg`)
│  │  │  └─ diag_fault_log_report (`D7:BF36` / `0x75FF36`, `diag_dtc`)
│  │  └─ crg_drv_EB_A73C (`EB:A73C` / `0x7AE73C`, `mcal_crg`)
│  │     ├─ cw_far_ptr_cmp (`FF:DE4F` / `0x7FDE4F`, `rt`) [in src/] *(see above)*
│  │     └─ lib_hal_eb_fn_EB_A887 (`EB:A887` / `0x7AE887`, `hal_mcal`) *(see above)*
│  ├─ hal_eb_fn_EB_A1DB (`EB:A1DB` / `0x7AE1DB`, `hal_mcal`)
│  │  ├─ hal_eb_fn_EB_A77C (`EB:A77C` / `0x7AE77C`, `hal_mcal`)
│  │  │  ├─ cw_far_ptr_cmp (`FF:DE4F` / `0x7FDE4F`, `rt`) [in src/] *(see above)*
│  │  │  └─ lib_hal_eb_fn_EB_A887 (`EB:A887` / `0x7AE887`, `hal_mcal`) *(see above)*
│  │  └─ crg_drv_EB_A73C (`EB:A73C` / `0x7AE73C`, `mcal_crg`) *(see above)*
│  └─ mpu_init (`EA:9E5F` / `0x7A9E5F`, `mcal_mpu`)
└─ StartOS (`FF:D721` / `0x7FD721`, `os`) [in src/]
   ├─ osInitInterruptPriorities (`FF:D440` / `0x7FD440`, `os`) [in src/]
   ├─ lib_memset_far (`FD:821A` / `0x7F421A`, `lib`)
   ├─ osReadyQueueInsert (`FF:D60C` / `0x7FD60C`, `os`) [in src/]
   ├─ osStartTickTimer (`FF:D379` / `0x7FD379`, `os`) [in src/]
   │  └─ j_osStopTickTimer (`FF:D376` / `0x7FD376`, `os`) [in src/]
   ├─ c (`FF:D0C2` / `0x7FD0C2`, `startup`) [in src/]
   │  └─ osFireAlarmAction (`FF:D13B` / `0x7FD13B`, `os`) [in src/]
   │     ├─ osSetEvent_Core (`FF:D397` / `0x7FD397`, `os`) [in src/]
   │     │  └─ *(1 callees omitted at depth 5+)*
   │     └─ osReadyQueueInsert (`FF:D60C` / `0x7FD60C`, `os`) [in src/] *(see above)*
   ├─ os_idle_hook (`D6:92BE` / `0x7592BE`, `os`)
   ├─ task1_extended_10ms (`D6:92C3` / `0x7592C3`, `os`) *(indirect/table)*
   │  ├─ task1_snapshot_out (`EA:A05C` / `0x7AA05C`, `sched`) *(indirect/table)*
   │  ├─ sched_main_timeslice (`D6:8C59` / `0x758C59`, `sched`) *(indirect/table)*
   │  │  ├─ cw_switch_tab8_u8_rel (`FF:DDCE` / `0x7FDDCE`, `rt`) [in src/]
   │  │  ├─ diag_fault_log_report (`D7:BF36` / `0x75FF36`, `diag_dtc`) *(see above)*
   │  │  ├─ sys_d6_sm_D6_9096 (`D6:9096` / `0x759096`, `sys_core`)
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sys_d6_fn_D6_8F11 (`D6:8F11` / `0x758F11`, `sys_core`)
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_app_modules_init (`E8:B851` / `0x7A3851`, `sched`) *(indirect/table)*
   │  │  │  └─ *(75 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_1 (`E8:BA2D` / `0x7A3A2D`, `sched`) *(indirect/table)*
   │  │  │  └─ *(17 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_2 (`E8:BA72` / `0x7A3A72`, `sched`) *(indirect/table)*
   │  │  │  └─ *(22 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_3 (`E8:BACB` / `0x7A3ACB`, `sched`) *(indirect/table)*
   │  │  │  └─ *(6 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_4 (`E8:BAE4` / `0x7A3AE4`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_5 (`E8:BAE9` / `0x7A3AE9`, `sched`) *(indirect/table)*
   │  │  │  └─ *(5 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_6 (`E8:BAFE` / `0x7A3AFE`, `sched`) *(indirect/table)*
   │  │  │  └─ *(13 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_7 (`E8:BB33` / `0x7A3B33`, `sched`) *(indirect/table)*
   │  │  │  └─ *(2 callees omitted at depth 5+)*
   │  │  ├─ sched_app_slot_8 (`E8:BB3C` / `0x7A3B3C`, `sched`) *(indirect/table)*
   │  │  │  └─ *(3 callees omitted at depth 5+)*
   │  │  ├─ sched_hal_slot_0 (`E8:AF7E` / `0x7A2F7E`, `sched`) *(indirect/table)*
   │  │  ├─ sched_hal_slot_1 (`E8:B035` / `0x7A3035`, `sched`) *(indirect/table)*
   │  │  │  └─ *(4 callees omitted at depth 5+)*
   │  │  ├─ sched_hal_slot_2 (`E8:B063` / `0x7A3063`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_com_init (`FD:93D2` / `0x7F53D2`, `sched`) *(indirect/table)*
   │  │  │  └─ *(7 callees omitted at depth 5+)*
   │  │  ├─ sched_com_tick (`FD:9417` / `0x7F5417`, `sched`) *(indirect/table)*
   │  │  │  └─ *(12 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_0 (`FD:9499` / `0x7F5499`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_1 (`FD:949E` / `0x7F549E`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_2 (`FD:94A3` / `0x7F54A3`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_3 (`FD:94A8` / `0x7F54A8`, `sched`) *(indirect/table)*
   │  │  │  └─ *(3 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_4 (`FD:94B5` / `0x7F54B5`, `sched`) *(indirect/table)*
   │  │  │  └─ *(2 callees omitted at depth 5+)*
   │  │  ├─ sched_com_slot_5 (`FD:94BE` / `0x7F54BE`, `sched`) *(indirect/table)*
   │  │  │  └─ *(1 callees omitted at depth 5+)*
   │  │  └─ sched_com_slot_6 (`FD:94C3` / `0x7F54C3`, `sched`) *(indirect/table)*
   │  │     └─ *(1 callees omitted at depth 5+)*
   │  └─ bist_task1_dispatcher (`D6:A165` / `0x75A165`, `bist`) *(indirect/table)*
   │     ├─ cw_switch_tab8_u8_rel (`FF:DDCE` / `0x7FDDCE`, `rt`) [in src/] *(see above)*
   │     └─ set_ram4568_D6_A15B (`D6:A15B` / `0x75A15B`, `sys_core`)
   └─ task2_basic_fast (`D6:9320` / `0x759320`, `os`) *(indirect/table)*
      ├─ task2_snapshot_in (`D8:8000` / `0x760000`, `sched`) *(indirect/table)*
      └─ safety_task2_main (`D8:80DA` / `0x7600DA`, `body_app`) *(indirect/table)*
         ├─ os_trace_start (`D6:BB69` / `0x75BB69`, `os`)
         │  └─ *(3 callees omitted at depth 5+)*
         ├─ os_trace_end (`D6:BBD8` / `0x75BBD8`, `os`)
         │  └─ *(3 callees omitted at depth 5+)*
         ├─ safety_task2_run_checks (`D8:8753` / `0x760753`, `body_app`)
         │  └─ *(13 callees omitted at depth 5+)*
         ├─ safety_task2_fn_D8_8843 (`D8:8843` / `0x760843`, `body_app`)
         │  └─ *(2 callees omitted at depth 5+)*
         ├─ fast_sm_E9_AD66 (`E9:AD66` / `0x7A6D66`, `body_app`)
         │  └─ *(1 callees omitted at depth 5+)*
         ├─ safety_task2_fn_D8_8862 (`D8:8862` / `0x760862`, `body_app`)
         │  └─ *(1 callees omitted at depth 5+)*
         ├─ safety_task2_fn_D8_8871 (`D8:8871` / `0x760871`, `body_app`)
         │  └─ *(1 callees omitted at depth 5+)*
         ├─ safety_task2_fn_D8_8852 (`D8:8852` / `0x760852`, `body_app`)
         │  └─ *(2 callees omitted at depth 5+)*
         └─ fast_fn_E9_ACAB (`E9:ACAB` / `0x7A6CAB`, `body_app`)
```

## 3. Delegation Workstreams (Depth 0–4 Non-Fixed-Flash Backbone)

Functions in `PPAGE 0xFF` (`0x7FC000..0x7FEBFF`) are already reconstructed as human-friendly C99 in `src/` (`bcm_startup.c`, `bcm_osek_rtos.c`, `bcm_cw_runtime.c`, `bcm_isr_wrappers.c`). The remaining Depth 0–4 backbone functions are partitioned into 4 independent analysis groups for parallel reconstruction:

### Group 1: Boot, Early Hardware, CRG/PLL & MPU Init → `src/bcm_hw_init.c` (11 functions)

| Depth | Ghidra Addr | Logical | Symbol | Subsystem | Callees |
| :---: | :--- | :--- | :--- | :--- | ---: |
| 0 | `0x7593A6` | `D6:93A6` | `app_main` | `entry` | 2 |
| 1 | `0x7AE192` | `EB:A192` | `hw_init_early` | `init` | 4 |
| 2 | `0x7A9E5F` | `EA:9E5F` | `mpu_init` | `mcal_mpu` | 0 |
| 2 | `0x7AE1B3` | `EB:A1B3` | `hal_eb_fn_EB_A1B3` | `hal_mcal` | 3 |
| 2 | `0x7AE1DB` | `EB:A1DB` | `hal_eb_fn_EB_A1DB` | `hal_mcal` | 2 |
| 2 | `0x7AE661` | `EB:A661` | `crg_pll_init` | `mcal_crg` | 1 |
| 3 | `0x75FF1D` | `D7:BF1D` | `crg_drv_D7_BF1D` | `mcal_crg` | 1 |
| 3 | `0x7AE6B9` | `EB:A6B9` | `crg_clock_mode_cfg` | `mcal_crg` | 2 |
| 3 | `0x7AE73C` | `EB:A73C` | `crg_drv_EB_A73C` | `mcal_crg` | 2 |
| 3 | `0x7AE77C` | `EB:A77C` | `hal_eb_fn_EB_A77C` | `hal_mcal` | 2 |
| 4 | `0x7AE887` | `EB:A887` | `lib_hal_eb_fn_EB_A887` | `hal_mcal` | 0 |

### Group 2: Task 1, Main Timeslice Scheduler, HAL Slots & BIST → `src/bcm_scheduler_task1.c` (14 functions)

| Depth | Ghidra Addr | Logical | Symbol | Subsystem | Callees |
| :---: | :--- | :--- | :--- | :--- | ---: |
| 2 | `0x7592BE` | `D6:92BE` | `os_idle_hook` | `os` | 0 |
| 2 | `0x7592C3` | `D6:92C3` | `task1_extended_10ms` | `os` | 3 |
| 3 | `0x758C59` | `D6:8C59` | `sched_main_timeslice` | `sched` | 25 |
| 3 | `0x75A165` | `D6:A165` | `bist_task1_dispatcher` | `bist` | 2 |
| 3 | `0x7AA05C` | `EA:A05C` | `task1_snapshot_out` | `sched` | 0 |
| 4 | `0x758F11` | `D6:8F11` | `sys_d6_fn_D6_8F11` | `sys_core` | 1 |
| 4 | `0x759096` | `D6:9096` | `sys_d6_sm_D6_9096` | `sys_core` | 1 |
| 4 | `0x75A15B` | `D6:A15B` | `set_ram4568_D6_A15B` | `sys_core` | 0 |
| 4 | `0x75BB69` | `D6:BB69` | `os_trace_start` | `os` | 3 |
| 4 | `0x75BBD8` | `D6:BBD8` | `os_trace_end` | `os` | 3 |
| 4 | `0x75FF36` | `D7:BF36` | `diag_fault_log_report` | `diag_dtc` | 0 |
| 4 | `0x7A2F7E` | `E8:AF7E` | `sched_hal_slot_0` | `sched` | 0 |
| 4 | `0x7A3035` | `E8:B035` | `sched_hal_slot_1` | `sched` | 4 |
| 4 | `0x7A3063` | `E8:B063` | `sched_hal_slot_2` | `sched` | 1 |

### Group 3: Task 2 Fast Safety Partition (ASIL Monitor & Snapshot) → `src/bcm_task2_safety.c` (10 functions)

| Depth | Ghidra Addr | Logical | Symbol | Subsystem | Callees |
| :---: | :--- | :--- | :--- | :--- | ---: |
| 2 | `0x759320` | `D6:9320` | `task2_basic_fast` | `os` | 2 |
| 3 | `0x760000` | `D8:8000` | `task2_snapshot_in` | `sched` | 0 |
| 3 | `0x7600DA` | `D8:80DA` | `safety_task2_main` | `body_app` | 9 |
| 4 | `0x760753` | `D8:8753` | `safety_task2_run_checks` | `body_app` | 13 |
| 4 | `0x760843` | `D8:8843` | `safety_task2_fn_D8_8843` | `body_app` | 2 |
| 4 | `0x760852` | `D8:8852` | `safety_task2_fn_D8_8852` | `body_app` | 2 |
| 4 | `0x760862` | `D8:8862` | `safety_task2_fn_D8_8862` | `body_app` | 1 |
| 4 | `0x760871` | `D8:8871` | `safety_task2_fn_D8_8871` | `body_app` | 1 |
| 4 | `0x7A6CAB` | `E9:ACAB` | `fast_fn_E9_ACAB` | `body_app` | 0 |
| 4 | `0x7A6D66` | `E9:AD66` | `fast_sm_E9_AD66` | `body_app` | 1 |

### Group 4: App Module Init/Tick & Comms Slot Dispatchers → `src/bcm_app_com_dispatch.c` (19 functions)

| Depth | Ghidra Addr | Logical | Symbol | Subsystem | Callees |
| :---: | :--- | :--- | :--- | :--- | ---: |
| 2 | `0x7F421A` | `FD:821A` | `lib_memset_far` | `lib` | 0 |
| 4 | `0x7A3851` | `E8:B851` | `sched_app_modules_init` | `sched` | 75 |
| 4 | `0x7A3A2D` | `E8:BA2D` | `sched_app_slot_1` | `sched` | 17 |
| 4 | `0x7A3A72` | `E8:BA72` | `sched_app_slot_2` | `sched` | 22 |
| 4 | `0x7A3ACB` | `E8:BACB` | `sched_app_slot_3` | `sched` | 6 |
| 4 | `0x7A3AE4` | `E8:BAE4` | `sched_app_slot_4` | `sched` | 1 |
| 4 | `0x7A3AE9` | `E8:BAE9` | `sched_app_slot_5` | `sched` | 5 |
| 4 | `0x7A3AFE` | `E8:BAFE` | `sched_app_slot_6` | `sched` | 13 |
| 4 | `0x7A3B33` | `E8:BB33` | `sched_app_slot_7` | `sched` | 2 |
| 4 | `0x7A3B3C` | `E8:BB3C` | `sched_app_slot_8` | `sched` | 3 |
| 4 | `0x7F53D2` | `FD:93D2` | `sched_com_init` | `sched` | 7 |
| 4 | `0x7F5417` | `FD:9417` | `sched_com_tick` | `sched` | 12 |
| 4 | `0x7F5499` | `FD:9499` | `sched_com_slot_0` | `sched` | 1 |
| 4 | `0x7F549E` | `FD:949E` | `sched_com_slot_1` | `sched` | 1 |
| 4 | `0x7F54A3` | `FD:94A3` | `sched_com_slot_2` | `sched` | 1 |
| 4 | `0x7F54A8` | `FD:94A8` | `sched_com_slot_3` | `sched` | 3 |
| 4 | `0x7F54B5` | `FD:94B5` | `sched_com_slot_4` | `sched` | 2 |
| 4 | `0x7F54BE` | `FD:94BE` | `sched_com_slot_5` | `sched` | 1 |
| 4 | `0x7F54C3` | `FD:94C3` | `sched_com_slot_6` | `sched` | 1 |

## 4. Depth 5 Overview (Next Tier Down: Application & Comms Modules)

Depth 5 contains the `200` module-level entry points invoked by the Group 4 dispatchers:
- `sched_app_modules_init` (`E8:B851`) → 75 `body_app` module `*_init` routines
- `sched_app_slot_0..8` (`E8:BA14..BB3C`) → 74 `body_app` periodic `*_tick` / `*_sm` routines
- `sched_com_init` / `sched_com_tick` / `sched_com_slot_0..6` (`FD:93D2..94C3`) → comms/signal/diagnostic stack entries

Full adjacency lists for all `1,168` reachable functions (Depth 0–9) are stored in [call_graph.json](../disasm/call_graph.json).
