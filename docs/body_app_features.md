# BCMii `body_app` Subsystem Feature Map (`BV6N-14C094-AS`)

Instruction-level reverse engineering of all **75 periodic `body_app` modules** (`E8:B851` inits + `E8:BA14..BB3C` slots 0–8) and the **Task 2 ASIL safety-critical partition** (`D8:80DA`).

- **Registry**: [tools/body_app_features.py](../tools/body_app_features.py)
- **Generated Rename Map**: [disasm/function_map.json](../disasm/function_map.json) (`734` `body_app` functions: `401` verified anchors, `321` observed module helpers, `12` remaining low-level utility stubs; all applied to `ghidra_proj/BCMii_BV6N_14C094_AS` via `ApplyFunctionNames.java`).

---

## 1. Key Architectural Discoveries Used as Evidence Anchors

1. **Central Car Configuration (CCC / AsBuilt) Mirror (`0xED06..0xEDE3`)**:
   - Application modules read vehicle configuration bytes directly via `LDAB 0xEDxx` (e.g., `0xED06` engine/variant, `0xED07` battery/start-stop, `0xED09` LHD/RHD, `0xED0D` doors/body, `0xED0F` front fog, `0xED11..14` headlamps/DRL/fog, `0xED16` keyless/PATS, `0xED17` heated glass/FFH, `0xED18..1A` wipers/rain/headlamp wash, `0xED28`/`0xED2B` HVAC / Manual A/C, `0xED6B` EBL, `0xEDDF` Auto Start-Stop).
   - **Correction**: `E7:A497` (`ign_sw_arb_tick`) was previously mislabeled `diag_boot_rom_bridge` because `LDAB 0xed0b`/`0xed16` fell in the `0xEC00..0xFFFF` range; those are CCC reads, not Bootloader ROM calls.
   - **Inline Switch-Table Corrections**: `D7:8000`, `D8:973C`, `DC:8000`, `E4:B9F4`, and `E8:BF21` were previously misclassified as `mcal_*` drivers because Ghidra decoded inline `cw_switch_tab8_u8_rel` offset bytes as direct-page I/O instructions; all five are confirmed `body_app` state machines.
2. **Hardware Output & UDS `0x2F` IOControl Bridge (`FD:45B6`)**:
   - `body_app` writes application commands to `AppCmd 0x1107..0x114F`; `FD:45B6` applies UDS `0x2F` override masks (`0x45F4`/`0x463F`) to produce `HwOut 0x115F..0x1195`, monitored by `EE`/`EF` ISO 14229 output-circuit DTC handlers (`FLASH_PF4_9300` `0x1039..0x18FA`, `246` DTCs) and `FA:8015` UDS `0x22` DIDs (`FLASH_PF4_9300` `0x00DC..0x0371`, `331` DIDs).
3. **Global Inter-Module Dataflow Bus**:
   - `0x1310` (Power Mode `0..9`, written solely by `pwr_mode_tick` `E7:BE1D`, read by 36 modules), `0x130F` (Vehicle Mode `0=Normal, 3=Transport, 5=Crash`, written solely by `veh_mode_sm` `E7:82FD`, read by 23 modules), `0x1312` (Run/Engine state), `0x132D` (BMS load-shed stage `0..8`, written by `bms_load_shed_tick` `E1:B1E3`), `0x132A`/`0x132C` (filtered speed/motion, `veh_spd_filter_run` `DF:B8D1`), `0x1430` (per-feature sleep-inhibit flags), `0x1437`/`0x1438` (bulb-life voltage-compensated PWM duty, `pwm_volt_comp_tick` `D8:92C1`), `D6:9C17` (atomic test-and-clear bit consumer on `0x37xx..0x39xx`).

---

## 2. Discovered `body_app` Features & Renamed Functions

### A. Wipers, Washers & Rain Sensor
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M50** | Front Wiper, LIN Rain Sensor & Windscreen Washer | `wiper_front_wash_tick` (`DF:965C`), `wiper_front_wash_init` (`DF:972F`), `wiper_front_wash_run` (`DF:90CC`), `wiper_front_wash_relay_drv` (`DF:8F25`), `wiper_front_wash_decode_stalk` (`E1:BF80`), `wiper_front_wash_eval_rain` (`E0:8646`) | Drives Front Wiper Relay `0x1113:02` (`B1096`), wiper motor/park `0x1127`, washer `0x1117:08`; stalk `0x1224`, rain sensor `0x14FB`/`0x1227`, CCC `ED19/ED42` |
| **M58** | Rear Wiper & Reverse-Gear Auto-Wipe | `wiper_rear_tick` (`E2:965D`), `wiper_rear_init` (`E2:999E`), `wiper_rear_sm_dispatch` (`E2:8F86`), `wiper_rear_scale_timers` (`E2:9337`) | Drives Rear Wiper Relay `0x1113:08` (`B1C77`); auto-wipes on reverse gear `0x140B==1`, CCC `ED0B/ED19/ED90` |
| **M67** | Headlamp Washer Control | `headlamp_wash_tick` (`E6:90EF`), `headlamp_wash_init` (`E6:9129`), `headlamp_wash_sm` (`E6:8E93`), `headlamp_wash_cfg_eval` (`E7:BE67`), `headlamp_wash_pulse_drv` (`E7:BF1C`) | Drives Headlamp Washer Relay `0x1107:20` (`B1C82`); CCC `ED1A==2`, low beams `0x1209:08`, `300 ms` pulse / 5-wash interval (`14C095 0x307D/307E`) |
| **M05** | Front Wiper & Rain Sensor LIN Fault Debouncer | `wiper_rain_fault_tick` (`D7:B61E`), `wiper_rain_fault_init` (`D7:BA0A`) | 6 symmetric `0..10` (`+2/-1`) LIN fault counters (`0x120C..1212`, `0x14FB`/`0x1500`) -> `0x14D3`/`0x14C7` (`B1131/B1D38/B10AD`) |
| **M00** | Front Wiper LIN / BMS Event Counter Monitor | `wiper_lin_mon_tick` (`D6:8683`), `wiper_lin_mon_init` (`D7:BE9F`), `wiper_lin_mon_count_events` (`D7:BCEE`), `wiper_lin_mon_clear_events` (`D7:BDC1`) | `0x14C7:01/04` (`B1131/B1D38`), NVM counters `0x16FA/FB/F3` (DIDs `417A/418E`) |

### B. Manual A/C Climate Control & Auxiliary PTC Heater
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M24** | Manual A/C Request & Blower Fan Relay | `ac_req_tick` (`DB:9C30`), `ac_req_init` (`DB:9C43`), `ac_req_state_machine` (`DB:9A9E`), `ac_req_check_hvac_present` (`DB:9A44`), `ac_req_reset` (`DC:BFE9`) | Drives Blower Fan Relay `0x1113:10` (`B10AF`) & CAN A/C clutch request `0x1317:04`; checks CCC `ED2B` & HVAC presence `0x1D95` (`U0164`) |
| **M25** | A/C Evaporator Temperature Sensor Conditioning | `ac_evap_temp_tick` (`DB:9E9A`), `ac_evap_temp_init` (`DB:9F3B`), `ac_evap_temp_ntc_lookup` (`DB:9D0C`), `ac_evap_temp_publish` (`DB:9E12`) | Reads `0x111F` mV (`EE:B310` <- `0x11E0` `B1B71`/DID `411A`), 6-pt NTC LUT (`100..4900 mV` -> `+80..-55°C`), publishes `(T+50)/0.125` to CAN `0x1343` |
| **M26** | Manual A/C Blower / PTC Heater PWM Control | `ac_blower_tick` (`DB:9F8A`), `ac_blower_init` (`DB:A0D0`), `ac_blower_div_round_u16` (`DB:9F68`) | Gated by CCC `ED28==2` (Manual A/C) & `0x1D95==0`; drives PWM `0x1138` -> `HwOut 0x117A` (`B10EA` PTC/Blower) & load request `0x1444` |
| **M06** | Climate / Thermal Ambient-Coolant LUT & Switch | `thermal_ctrl_tick` (`D7:BC18`), `thermal_ctrl_init` (`D7:BCC6`), `thermal_ctrl_sm` (`D6:8000`), `thermal_ctrl_lut_interp_1d` (`D7:BB05`) | Scales Evap `0x1343`, Ambient `0x1247`, Coolant `0x1244`, 1D LUTs `0xC37D..C385` -> `D6:8000` climate/thermal state switch |

### C. Heated Glass & Scheduled Auxiliary Parking Heater (FFH)
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M17** | Heated Windshield, Rear Defrost & Heated Mirrors | `heated_glass_tick` (`DA:8837`), `heated_glass_init` (`DA:8887`), `heated_glass_main` (`DA:8321`), `heated_glass_front_sm` (`DB:B93E`), `heated_glass_rear_sm` (`DA:8000`), `heated_glass_auto_cold` (`DB:B782`) | Drives Heated Windshield `0x1113:80` (`B1097`), Heated Rear Window `0x1113:04` (`B1C84`), Heated Mirrors/Nozzles `0x112E/30` (`B112D/B1133`); auto cold start `<5°C` ambient & `<65°C` coolant, CCC `ED17` |
| **M19** | Scheduled Auxiliary / Parking Heater (FFH) | `aux_heater_sched_tick` (`DA:BFFB`), `aux_heater_sched_init` (`D7:B1A3`), `aux_heater_sched_main` (`D7:AC5B`), `aux_heater_sched_sm` (`D7:A7BA`), `aux_heater_sched_diff_min` (`D7:A93A`) | Full calendar/leap-year math (`1440 min/day`) comparing scheduled start `0x15F4..15F7` against RTC `0x13C5..13CA`; CCC `ED17==2|3` |

### D. Exterior & Interior Lighting
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M40** | Headlamps (Low Beam, DRL, Autolamp, Front Fog, FMH) | `ext_headlamp_tick` (`DD:8881`), `ext_headlamp_init` (`DD:8904`), `ext_headlamp_update_lowbeam_drl` (`DD:8295`), `ext_headlamp_eval_front_fog` (`DD:8090`), `ext_headlamp_eval_switch` (`DE:B37C`), `ext_headlamp_eval_autolamp` (`DE:B3B1`), `ext_headlamp_follow_me_home` (`DE:BDC6`) | Drives Low Beams L/R `0x1143/45` (`B1D00/B1D01`), DRL/Front Fog `0x1132` (`B1092`), relay `0x1116:10`; switch `0x1228`, Follow-Me-Home, CCC `ED0F/11/12/19/59` |
| **M42** | Turn Signals, Hazard Flasher & Emergency Flash | `ext_turn_hazard_tick` (`DD:A4D5`), `ext_turn_hazard_init` (`DD:A5B8`), `ext_turn_hazard_sm` (`DD:A068`), `ext_turn_hazard_drive_outputs` (`DD:9EA3`), `ext_turn_hazard_eval_hazard_sw` (`DD:A08B`) | Drives L/R Turn Lamps `0x114B/4D` (`B1D06/B1D07`), Hazard LED `0x14E9`, 60 s stuck-switch (`B1D35`), lane-change, bulb-outage fast flash, EBL/crash/alarm flash |
| **M48** | Stop / Brake Lamps (L, R, CHMSL) & EBL | `ext_brake_lamp_tick` (`DE:AFD2`), `ext_brake_lamp_init` (`DE:B05C`), `ext_brake_lamp_update` (`DE:AAC7`), `ext_brake_lamp_drive_outputs` (`DE:A714`) | Drives Stop L/R `0x113C/3A` (`C111A/B`) & CHMSL `0x1136` (`B1115`); brake pedal plausibility & Emergency Brake Light (CCC `ED6B`) -> `0x145E` |
| **M47** | Position / Parking Lamps & Standing Light (`Parklicht`) | `ext_park_lamp_tick` (`DE:A412`), `ext_park_lamp_init` (`DE:A445`), `ext_park_lamp_update` (`DE:9ECA`), `ext_park_lamp_eval_standing` (`DF:BF89`) | Drives L/R Position `0x1149/47` (`B1098/B1099`) & License Plate `0x1134` (`B109B`); single-side `Parklicht` via stalk `0x125E`, `>17V` inhibit |
| **M43** | Rear Fog & Exterior Auxiliary/Marker Lamps | `ext_rear_fog_tick` (`DD:AB4A`), `ext_rear_fog_init` (`DD:AB83`), `ext_rear_fog_update` (`DD:A707`), `ext_rear_fog_eval_drl_aux` (`DD:A677`) | Drives Rear Fog `0x114F` (`B1A79`) & Aux Marker `0x1117:02`; CCC `ED11/13/14` |
| **M41** | Reversing Lamp Control | `ext_reverse_lamp_tick` (`DD:892C`), `ext_reverse_lamp_init` (`DD:8A1C`) | Reverse gear `0x140B==1` -> Reversing Lamp `0x1117:80` |
| **M02** | Exterior Lighting / Fog CAN Telltale Arbiter | `ext_light_ind_tick` (`D7:85CF`), `ext_light_ind_init` (`D7:8A53`) | Arbitrates cluster telltale code `0x136E` (CAN TX); CCC `ED0F/15/C5` |
| **M08** | Voltage-Compensated Bulb PWM Duty Scaler | `pwm_volt_comp_tick` (`D8:92C1`) | Scales battery voltage `0x111B` into `60%..100%` PWM factors `0x1437/1438` used by M40/42/43/47/48 |
| **M51** | Ambient Light Sensor (ALS) & Autolamp Twilight | `als_twilight_tick` (`DF:9CF2`), `als_twilight_init` (`DF:9DB8`), `als_twilight_classify_level` (`DF:975C`), `als_twilight_eval_autolamp` (`DF:9806`) | 10-sample moving average of ALS ADC `0x1123` (`B1A85`, DID `412A`) -> 6 levels `0x13AF` & autolamp darkness `0x1317:40` |
| **M52** | Interior Courtesy / Footwell Theatre-Dimming | `int_courtesy_dim_tick` (`DF:B173`), `int_courtesy_dim_init` (`DF:B262`), `int_courtesy_dim_fsm` (`DF:AB1F`), `int_courtesy_dim_eval_doors` (`DF:A9EC`) | Drives Courtesy Lamps `0x113F/1141` (`B1D13/B1D14`) & Dome PWM `0x1128` (`B1249`) with float theatre-dimming ramps |
| **M53** | Interior Illumination 32-Step Dimming Stepper | `int_dim_step_tick` (`DF:B44A`), `int_dim_step_init` (`DF:B473`), `int_dim_step_update_steps` (`DF:B39C`), `int_dim_step_lut15` (`DF:B353`) | 32-step dimming level `0x133B` & 15-pt LUT -> CAN `0x1335` |
| **M54** | Interior Switch Backlight PWM & CAN Dimming | `int_backlight_pwm_tick` (`DF:B738`), `int_backlight_pwm_init` (`DF:B7FB`), `int_backlight_pwm_lut4` (`DF:B663`), `int_backlight_pwm_lut15` (`DF:B543`) | Drives Switch Backlight PWM `0x112A` (`U2010`) & CAN dimming `0x133D` |
| **M28** | Lamp-Left-On Warning & Battery-Saver Supervisor | `light_batt_saver_tick` (`DB:B008`), `light_batt_saver_init` (`DB:B09C`), `light_batt_saver_eval` (`DB:AA53`), `light_batt_saver_sm` (`DB:A551`) | Monitors speed/doors/ign/park lamps with `40 s`/`60 s` timers -> `0x14C0:40`, CAN warnings, `U3003:16/17` |

### E. Central Door Locking, Door Ajar, Anti-Theft Alarm & Horn
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M57** | Central Door Locking, Deadlock, Child-Lock & Auto-Lock | `cdl_tick` (`E2:86C0`), `cdl_init` (`E2:8EBC`), `cdl_lock_ctrl_sm` (`E3:B035`), `cdl_deadlock_sm` (`E3:96C1`), `cdl_autolock_ctrl` (`E2:806B`), `cdl_childlock_ctrl` (`E3:B5B4`), `cdl_req_arbitrate` (`E3:BAF2`), `cdl_motor_fault_mon` (`E2:8000`), `cdl_feedback_ind` (`E4:B9F4`) | 44 funcs (12.8 KB); drives `0x1113:01` (`B10A5`), sets `0x14D2:03` (`B1108..B110B`), CCC `ED0D/22/23/25/30/46/54/6E` |
| **M29** | Door, Hood & Trunk Ajar Switch Manager | `door_ajar_tick` (`DB:B0C4`), `door_ajar_init` (`DB:B57E`) | LHD/RHD swap via CCC `ED09`; packs 6 ajar switches into `0x14BA/14BB` & CAN `0x1322/0x13C4` |
| **M65** | Anti-Theft Perimeter & Volumetric Alarm / Siren | `alarm_sec_tick` (`E3:8000`), `alarm_sec_init` (`E4:B7A0`), `alarm_sec_core_sm` (`E4:8000`), `alarm_sec_zone_proc` (`E5:8F78`), `alarm_sec_siren_ctrl` (`E5:94D8`), `alarm_sec_output_drv` (`E4:AB4B`) | Largest module (53+ funcs, 17.8 KB); drives alarm output `0x112C` (`B1287`), LIN BBS sounder `0x133F`, hazard `0x14BD`, panic log `0x1440` |
| **M45** | Horn & Alarm / RKE Chirp Control | `horn_chirp_tick` (`DE:96A3`), `horn_chirp_init` (`DF:BE82`) | Drives Horn Relay `0x1113:40` (`B1C55`); 60 s stuck-switch (`B1013/B1323`), RKE/alarm chirp pulses |

### F. PATS Immobilizer, ESCL Steering Column Lock & MyKey
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M12** | PATS Immobilizer & RKE / PEPS Key Auth Engine | `pats_auth_tick` (`D9:836B`), `pats_auth_init` (`D9:91F2`), `pats_auth_sm` (`D9:8000`), `pats_auth_key_learn` (`DA:94B1`), `pats_auth_transponder_sm` (`DA:9B14`), `pats_auth_rke_sm` (`DA:A23E`), `pats_auth_peps_sm` (`DA:A772`) | 28 funcs (14.3 KB); `D5:8000` cipher + `D6:9CC9` RNG, 128-B key table `0x1C04..1C7F`, Task2-gated CAN `0x13B2..13B7`, `B10D5/B10D7/B10D8/B11CC` |
| **M11** | Electronic Steering Column Lock (ESCL) | `escl_tick` (`D8:B78E`), `escl_init` (`D8:BA9C`), `escl_state_sm` (`D8:AC82`), `escl_challenge_proc` (`D8:B0B6`), `escl_diag_faults` (`D8:A883`) | Drives ESCL supply `0x1107:40` (`B1026`), `D5:8000` challenge-response, Task2-gated CAN `0x137B..1383`, `B1026:08..96`/`U0236:87` |
| **M04** | PATS / Keyless Speed & Ignition Interlock | `pats_interlock_tick` (`D7:B1BC`), `pats_interlock_init` (`D7:B5D6`) | Vehicle speed threshold `0x121B/100.0`, CCC `ED16/ED3E`, `B10D7:94` |
| **M13** | MyKey & Key-Fob Driver Profile Manager | `mykey_profile_tick` (`D9:9F09`), `mykey_profile_init` (`DA:BD47`), `mykey_profile_select_32b` (`D9:969D`), `mykey_profile_sm` (`D9:99E1`) | 5 key slots (`0x1616`), NVM-persisted per-key settings (`0x160C..162A`), 13 CAN TX signals |

### G. Power Mode, Ignition Switch, Vehicle Mode & Crash Detection
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M71** | Central Power Mode & Ignition State Manager | `pwr_mode_tick` (`E7:BE1D`), `pwr_mode_init` (`E7:BE3A`), `pwr_mode_sm` (`E6:8000`), `pwr_mode_dispatch` (`E6:8980`), `pwr_mode_sleep_chk` (`E7:B470`), `pwr_mode_set_acc` (`E7:B6CF`) | Sole writer of global `0x1310` (Off/KeyIn/Acc/Run/Crank) & `0x1312`; drives Ign/Run-Start relays `0x1126:01` (`B10E7`), `0x1125:40` (`B131A`), `0x1116:08` (`B112A`) |
| **M70** | Ignition / Start-Stop Switch & Interlock Arbitrator | `ign_sw_arb_tick` (`E7:A497`), `ign_sw_arb_init` (`E7:B37F`), `ign_sw_arb_eval` (`E7:9FC1`), `ign_sw_arb_interlock` (`E7:97F7`), `ign_sw_arb_pedal_chk` (`E7:8D8A`), `ign_sw_arb_key_chk` (`E7:9135`) | Switch contacts `0x1118:07` (`B108A/B/C`), key/pedal interlocks, CCC `ED0B/ED16` -> `0x1431/1435` feeding M71 |
| **M73** | Vehicle Mode Manager (Normal / Transport / Crash) | `veh_mode_tick` (`E8:BDEB`), `veh_mode_init` (`E8:BDF5`), `veh_mode_sm` (`E7:82FD`), `veh_mode_crash_chk` (`E7:8000`), `veh_mode_enter_transport` (`E8:BC91`), `veh_mode_exit_transport` (`E8:BCEA`) | Sole writer of global `0x130F` (`0=Normal, 3=Transport, 5=Crash`); 5x brake + 2x hazard in 10 s Transport gesture & `120 km` auto-exit |
| **M59** | Crash / Impact Event (RCM) Signal Detector | `crash_evt_tick` (`E2:99EC`), `crash_evt_init` (`E2:9B3A`) | 1000 ms debounced RCM crash detector -> `0x1434` (forces M73 Crash Mode `0x130F=5`) |
| **M61** | Crank / Starter-Inhibit & Post-Run Relay Control | `crank_postrun_tick` (`E2:A903`), `crank_postrun_init` (`E2:AB66`), `crank_postrun_sm` (`E2:A21A`), `crank_postrun_drv` (`E2:9FE3`) | Drives `0x1114:10` (`B10E5`) & `0x1125:01/04` (`B1206/B10C0`), CCC `ED06` |

### H. BMS, Smart Regenerative Charging, Auto Start-Stop & Load Shedding
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M20** | Auto Start-Stop (ASS) Supervisor & Inhibit Counters | `startstop_sup_tick` (`DB:8000`), `startstop_sup_init` (`DC:BDD4`), `startstop_state_machine` (`DC:BB74`), `startstop_eval_inhibits` (`DC:B9E8`), `startstop_inc_inhibit_counters` (`DC:B732`) | CCC `EDDF==2` & `ED07`; NVM event/inhibit counters `0x16C4..16DE` (DID `41A7`) |
| **M03** | Electrical Power Budget & Priority Load Shedding | `pwr_shed_tick` (`D7:A618`), `pwr_shed_init` (`D7:A660`), `pwr_shed_main` (`D7:A087`), `pwr_shed_alloc_loads` (`D7:98FE`), `pwr_shed_calc_budget` (`D7:9EE6`) | 27 funcs; priority-load table `0xC365..C369`, sheds heated glass & BMS loads using M63 budget `0x1432` |
| **M56** | BMS Power Management & Load-Shedding SM | `bms_load_shed_tick` (`E1:B1E3`), `bms_load_shed_init` (`E1:B75C`), `bms_load_shed_state_switch` (`E1:A197`), `bms_load_shed_interp_temp` (`E1:9665`) | 28 funcs, 68 floats; 12-state switch -> global load-shed stage `0x132D` (`0..8`), DID `4174` |
| **M64** | Battery Voltage Filter & 15-Bin Histogram | `batt_volt_mon_tick` (`E2:BDEB`), `batt_volt_mon_init` (`E2:BF33`), `batt_volt_mon_hist_update` (`E1:8E08`) | EMA filter -> `0x1439` mV; 15-bin histogram `11.5..12.8 V` in `0x1B90..1BAC` (DID `416F`) |
| **M63** | Battery / Alternator Power-Balance Estimator | `batt_load_bal_tick` (`E2:B39B`), `batt_load_bal_init` (`E2:BD56`) | 18-sample moving avg + 22 `14C095` calibrations (`0x30F8..3116`, CCC `ED06/07`) -> signed budget `0x1432` |
| **M44** | BMS Battery Thermal Model & 12-Bin Histogram | `bms_batt_temp_tick` (`DE:8000`), `bms_batt_temp_init` (`DF:BC34`), `bms_batt_temp_lut_lookup` (`DF:BB53`) | 53 floats; estimated battery temp `-40..+80°C` -> `0x3F07` (DID `408A`) & 12-bin histogram `<-30..>70°C` (DID `4156`) |
| **M21** | BMS Charge/Discharge Readiness Estimator | `bms_est_tick` (`DB:87CB`), `bms_est_init` (`DB:9602`), `bms_est_lut2d_lookup` (`DB:863D`) | 114 floats + 2D `-30..+45°C` LUTs (`14C095 0x33FE..352B`) -> `0x1446..1473` |
| **M37** | BMS / Smart Regenerative Charging SM | `bms_sm_tick` (`DC:ADF3`), `bms_sm_init` (`DC:AF76`), `bms_sm_eval` (`DC:AD45`), `bms_sm_step` (`DC:A858`) | Smart-charging state `0x1348` (`0..5`, DID `40D7`) |
| **M38** | Smart Charging Alternator Target Voltage Output | `alt_vset_out_tick` (`DC:AFBB`) | `(V*0.1 - 10.6)/0.1` -> CAN target voltage `0x1337..133A` (DID `4120`) |
| **M39** | Smart Charging Alternator Target Voltage 2D LUTs | `alt_vset_lut_tick` (`DC:B597`), `alt_vset_lut_eval_2d` (`DC:B575`) | 2D Batt-Temp × SOC LUTs (`14C095 0x3588..3592`) -> `0x1448..144A` |
| **M46** | BMS Fallback Alternator Voltage Setpoint | `bms_alt_vref_tick` (`DE:9C91`), `bms_alt_vref_lut1d` (`DE:9BB0`) | 4-pt temp LUT clamped `13.5–15.2 V` -> `0x143E` |
| **M22** | Smart Charging Electrical Load Mode Arbiter | `chg_mode_tick` (`DB:966A`) | Arbitrates load mode `0x3F06` (`0/1/2`, DID `EE1F`) |
| **M32** | BMS SOC Thresholds & Start-Stop Edge Counters | `bms_soc_tick` (`DC:8C37`), `bms_soc_init` (`DC:8CC0`), `bms_soc_eval_low_thresh` (`DC:8B65`), `bms_soc_count_inhibit_edges` (`DC:8821`) | `40%/45%/80%` SOC hysteresis -> `0x144F/1491`, 4 NVM counters `0x1C98..1C9B` (DID `411B`) |
| **M33** | BMS Charge / Start-Stop Energy Accumulators | `bms_accum_tick` (`DC:8D13`), `bms_accum_init` (`DC:96B4`) | 42 floats integrating energy/duration -> `0x1BF4..1BFE` |
| **M34** | BMS Battery Telemetry Histograms | `bms_hist_tick` (`DC:A0B5`), `bms_hist_init` (`DC:A0F8`), `bms_hist_bucket_1284` (`DC:9DEF`), `bms_hist_bucket_soc` (`DC:9F45`), `bms_hist_bucket_1285` (`DC:992E`) | 7-bin `0x1284` (DID `4096`), 6-bin SOC `95..25%` (DID `40A6`), 6-bin float `0x1285` (DID `40FC`) |
| **M35** | BMS LIN Sensor Fault & Comm Monitor | `bms_lin_mon_tick` (`DC:A12D`), `bms_lin_mon_init` (`DC:A511`) | Monitors LIN `0x14FD`/`0x1209:C0` + UDS `2F` overrides -> `0x14BE:01/02/40` (DID `5B17`) & `0x14D2:80` |
| **M36** | BMS Battery Type/Capacity & OCV Conditioning | `bms_cfg_tick` (`DC:A62B`), `bms_cfg_init` (`DC:A802`), `bms_cfg_map_batt_type` (`DC:A57D`) | CCC `EDD3` battery type -> `0x1365`; `12.8 V` OCV conditioning -> `0x1445/145C` |
| **M09** | BMS Power-Status & Analog Channel Scaler | `bms_adc_filter_tick` (`D8:9781`), `bms_adc_filter_init` (`D8:998A`), `bms_adc_filter_sm` (`D8:945B`), `bms_adc_filter_gate` (`D8:973C`) | Scales 5 MCAL ADC + 6 diag channels -> `0x1BE8..1BF2` (DIDs `401C–4027`) |
| **M55** | BMS Cold-Ambient Load Enable Request | `bms_cold_load_req_tick` (`E1:9246`), `bms_cold_load_req_init` (`E2:BFA9`) | SOC + ambient temp + engine run -> CAN TX `0x1317:08` |

### I. CAN Supervision, RTC Calendar, Vehicle Speed & Task 2 ASIL Safety Partition
| Module | Feature | Key Renamed Functions | Verified Hardware / DTC / Instruction Anchors |
| :--- | :--- | :--- | :--- |
| **M66/M69/M68** | 3-Group CAN RX Missing-Message Supervision | `can_mon_a_tick` (`E5:8B8B`), `can_mon_b_tick` (`E6:B722`), `can_mon_c_tick` (`E6:A47C`) + `can_mon_{a,b,c}_init` / `_poll_flags` / `_sm` | Identical 20 ms `slot3` template polling 10/7/10 CAN RX flags (`0x37xx`, SIGCFG `0x2577..25D3`), DIDs `4090`/`408B`/`40A7`, CCC `ED61/ED18/EDC1` |
| **M30** | Dual Redundant CAN Counter/Checksum Monitor | `can_redundant_mon_tick` (`DB:BFF7`), `can_redundant_mon_init` (`D8:BFDC`), `can_redundant_mon_run` (`D7:8000`), `can_redundant_mon_eval_channels` (`D8:BBD3`) | Dual CAN 4-bit rolling counter + `0xFF` checksums (`0x121A..1223`) -> `0x14C2:04` gating ESCL `0x1107:40` |
| **M49** | Real-Time Clock (RTC) & Calendar / Epoch Manager | `rtc_calendar_tick` (`DE:BFFB`), `rtc_calendar_init` (`D9:BD22`), `rtc_calendar_main` (`D9:B796`), `rtc_calendar_step_fields` (`D9:AF7C`), `rtc_calendar_epoch_to_date` (`D9:B36A`) | Leap-year epoch <-> calendar conversion, CAN RX/TX time sync (DID `4145`) |
| **M74** | Vehicle Speed Conditioning & Motion Detector | `veh_spd_tick` (`E8:BFF9`), `veh_spd_init` (`DF:BAB7`), `veh_spd_filter_run` (`DF:B8D1`) | Hysteresis (`14C095 0x32E8/32E9`) on raw speed `0x121B` -> filtered `0x132A` & motion `0x132C` |
| **Task 2** | ASIL Safety Monitor, RAM March & ESCL/PATS Gate | `safety_task2_main` (`D8:80DA`), `safety_task2_run_checks` (`D8:8753`), `safety_task2_chk_nibble_{a,b}` (`D8:8475/851D`), `safety_task2_chk_rc_{a,b}` (`D8:85C5/8685`), `safety_task2_chk_vote_{a,b,c}` (`D8:8876/8917/89B8`), `safety_task2_gate_142c` (`D8:8D56`) | Walking `0xAAAA/0x5555` RAM march (`0x7A04..7A9F`), 8 safety plausibility checks, `PORTE.6`, safety-gates ESCL (`0x7C:1AFA`) & PATS (`0x7C:13B6/2832/13C2`) CAN TX |

### J. Secondary / Utility `body_app` Modules
- **M01 (`b1390_ctrl_tick` `D6:885C` / `b1390_ctrl_init` `D7:BEE0`)**: `B1390:83` (DID `61BD`) 9-state controller feeding M32/M33 Start-Stop (`0x1499`).
- **M14 (`spd_lock_gate_tick` `D9:AE7A` / `spd_lock_gate_sm` `D9:AC70`)**: Speed-thresholded (`0–288 km/h`, CCC `ED6D/EDB9`) relay gate driving `0x1108:80` (`B113D`) into M18.
- **M18 (`nvm_hist_136f_tick` `DA:BF36` / `nvm_hist_136f_sm` `D9:A7D3` / `nvm_hist_136f_shift_log` `DA:BDBD`)**: Downstream of M14; 5-byte NVM history `0x1604..1608` (DID `40B3`) & CAN `0x136F`.
- **M31 (`body_cfg_sm_tick` `DC:8768` / `body_cfg_sm_dispatch` `DC:8000`)**: 7-channel CCC `ED16/ED25/ED66/EDB2` body mode SM (`0x1436` DID `4132`, `0x145A`, CAN `0x1394/13AD`).
- **M23 (`eng_runtime_tick` `DB:975A`)**: Engine-run elapsed-time conditioning (`0x1744..1746` -> CAN `0x13AB`).
- **M27 (`ed62_arb_tick` `DB:A0E8`)**: CCC `ED62` dual-timer arbiter -> CAN `0x1319:10`.
- **M60 (`sensor_fallback_tick` `E2:9B6B`)**: CCC `ED18/EDE1` sensor timeout & fallback `0x002F` -> CAN `0x132F/1334/13BB`.
- **M62 (`aux_latch_tick` `E2:B265` / `aux_latch_sm` `E2:ABB9`)**: Auxiliary output `0x1126:08` (`B1319`) & NVM wakeup flag latch `0x16E0:01`.
- **M72 (`pt_crank_cond_tick` `E7:BFF9` -> `pt_crank_cond_run` `DE:94B1`)**: Crank-mode (`0x1310==9`) CAN `0x1327/1329` conditioner.
- **M07 / M10 / M15 / M16 (`sig_14bc_tx_tick` `D8:9000`, `sig_1126_tx_tick` `D8:99DD`, `ign_fwd_15e8_tick` `D9:BD3B`, `deb_1112_tx_tick` `D9:BE62`)**: Dedicated debouncers and ignition-gated CAN TX signal relays.
- **Empty Init Stubs**: `body_stateless_init_stub_{DB_BFF1,DC_B200,DC_B72C,DC_BFE3,E6_BFF9}` (6-byte `RTC` stubs in `E8:B851` for stateless modules).
