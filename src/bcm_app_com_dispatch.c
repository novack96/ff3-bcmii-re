/**
 * @file bcm_app_com_dispatch.c
 * @brief Reverse-engineered Body Application & Communications/Middleware
 *        Dispatchers and Far Memset Utility for Ford Focus MK3 (MY2012) BCMii
 *        (BV6N-14C094-AS.VBF).
 *
 * Covers all 19 functions in disasm/decompiled_backbone/group4_app_com_dispatchers.c
 * plus `sched_app_slot_0_early` (omitted from group4, verified in disasm/pages/page_E8.asm):
 *   - Utility (PPAGE 0xFD):
 *       lib_memset_far         @ 0x7F421A [FD:821A]
 *   - Body Application Module Init & Periodic Slot Dispatchers (PPAGE 0xE8):
 *       sched_app_modules_init @ 0x7A3851 [E8:B851]  (75 module *_init calls)
 *       sched_app_slot_0_early @ 0x7A3A14 [E8:BA14]  ( 6 early power/mode ticks)
 *       sched_app_slot_1       @ 0x7A3A2D [E8:BA2D]  (17 periodic app ticks)
 *       sched_app_slot_2       @ 0x7A3A72 [E8:BA72]  (22 periodic app ticks)
 *       sched_app_slot_3       @ 0x7A3ACB [E8:BACB]  ( 6 CAN-mon/speed/ign ticks)
 *       sched_app_slot_4       @ 0x7A3AE4 [E8:BAE4]  ( 1 crank-conditioner tick)
 *       sched_app_slot_5       @ 0x7A3AE9 [E8:BAE9]  ( 5 BMS/load-shed/heater ticks)
 *       sched_app_slot_6       @ 0x7A3AFE [E8:BAFE]  (13 wiper/BMS/RTC ticks)
 *       sched_app_slot_7       @ 0x7A3B33 [E8:BB33]  ( 2 BMS config/est ticks)
 *       sched_app_slot_8       @ 0x7A3B3C [E8:BB3C]  ( 3 BMS SOC/accum/LIN ticks)
 *   - Comms / Signal / Diagnostic Middleware Dispatchers (PPAGE 0xFD):
 *       sched_com_init         @ 0x7F53D2 [FD:93D2]
 *       sched_com_tick         @ 0x7F5417 [FD:9417]
 *       sched_com_slot_0..6    @ 0x7F5499..0x7F54C3 [FD:9499..FD:94C3]
 *
 * Verified directly against disasm/pages/page_E8.asm, disasm/pages/page_FD.asm,
 * disasm/function_map.json, and docs/body_app_features.md.
 *
 * Evidence Rubric:
 *   - CONFIRMED : Exact instruction sequence, call targets, RAM/PPAGE addresses,
 *                 and verified body_app module/com_sig bindings.
 *   - INFERRED  : Semantic interpretation of middleware state codes, error tags,
 *                 and unmapped com_init / com_tick internals.
 *   - UNKNOWN   : Exact internal meaning of individual com_sig / mw_util stubs
 *                 not yet fully decompiled.
 */

#include "bcm_fixed_upper.h"
#include "bcm_structs.h"

/* ========================================================================== */
/* External RAM Globals (MMCCTL1 = 0x0F, RPAGE = 0xF9)                        */
/* ========================================================================== */
/*
 * Note on Ghidra decompiler artifacts:
 *   - Paged RAM (0x1000..0x1FFF, RPAGE=0xF9 -> global 0x0F9000..0x0F9FFF):
 *     Ghidra assumed RPAGE=0xFD in static analysis (`(uint3)RPAGE << 0xc | off`).
 *   - Fixed RAM (0x2000..0x3FFF -> global 0x0FE000..0x0FFFFF):
 *     Mapped by Ghidra as DAT_0ff7fd / DAT_0ff913 / DAT_0ff918.
 */

/** CONFIRMED: Central Power Mode (0=Off .. 9=Crank), written by pwr_mode (E6:851D). */
extern volatile uint8_t g_power_mode_1310;          /* 0x1310 -> global 0x0F9310 */

/** CONFIRMED: Shared feature/comms status byte; bit 4 (0x10) = comms active (read by F8/ED/EE). */
extern volatile uint8_t g_app_com_flags_14BF;       /* 0x14BF -> global 0x0F94BF */

/** CONFIRMED: Previous comms manager state returned by com_tick_FC_AD35. */
extern volatile int16_t g_com_prev_state_1F52;      /* 0x1F52 -> global 0x0F9F52 */

/** CONFIRMED: Comms tick cycle-started latch (1 = run com_tick_FC_894B on next tick). */
extern volatile uint8_t g_com_cycle_started_1F54;   /* 0x1F54 -> global 0x0F9F54 */

/** CONFIRMED: Fixed-RAM comms status mirror; bit 2 (0x04) = comms active (read by Task 2 @ D8:8DBB). */
extern volatile uint8_t g_task2_com_status_37FD;    /* 0x37FD -> global 0x0FF7FD */

/** CONFIRMED mechanics / INFERRED role: Set to 1 on state 1 -> !{1,2} exit; consumed by rmw_ram3913_FD_95FE. */
extern volatile uint8_t g_com_state_exit_flag_3913; /* 0x3913 -> global 0x0FF913 */

/** CONFIRMED: Latched previous power mode for comms middleware (updated by sched_com_init & com_tick_FD_94FC). */
extern volatile uint8_t g_com_prev_power_mode_3918; /* 0x3918 -> global 0x0FF918 */

#define COM_FLAG_14BF_ACTIVE  0x10u
#define COM_FLAG_37FD_ACTIVE  0x04u

#define COM_INIT_ERR_SUBSYS   0x2A30u  /* INFERRED: com_init_FD_9611 failure code */
#define COM_INIT_ERR_CFG      0x2A31u  /* INFERRED: com_init_FD_9FB8 failure code */

#define COM_STATE_STANDBY     1        /* INFERRED: <= 1 inactive/standby, >= 2 active */
#define COM_STATE_ACTIVE_MIN  2

/* ========================================================================== */
/* External Body Application Module Init() Prototypes (75 calls, mode = 1)    */
/* ========================================================================== */

/* --- Power Mode, Ignition & Vehicle Mode (M73, M70, M71, M59, M61, M03) --- */
extern void veh_mode_init(uint8_t mode);                    /* 0x7A3DF5 [E8:BDF5] */
extern void ign_sw_arb_init(uint8_t mode);                  /* 0x79F37F [E7:B37F] */
extern void pwr_mode_init(uint8_t mode);                    /* 0x79FE3A [E7:BE3A] */
extern void crash_evt_init(uint8_t mode);                   /* 0x789B3A [E2:9B3A] */
extern void crank_postrun_init(uint8_t mode);               /* 0x78AB66 [E2:AB66] */
extern void pwr_shed_init(uint8_t mode);                    /* 0x75E660 [D7:A660] */

/* --- CAN Supervision, Redundancy, Speed & RTC (M69, M66, M68, M30, M74, M49) --- */
extern void can_mon_b_init(uint8_t mode);                   /* 0x79B85F [E6:B85F] */
extern void can_mon_a_init(uint8_t mode);                   /* 0x79BFBD [E6:BFBD] */
extern void can_mon_c_init(uint8_t mode);                   /* 0x79A64C [E6:A64C] */
extern void can_redundant_mon_init(uint8_t mode);           /* 0x763FDC [D8:BFDC] */
extern void veh_spd_init(uint8_t mode);                     /* 0x77FAB7 [DF:BAB7] */
extern void rtc_calendar_init(uint8_t mode);                /* 0x767D22 [D9:BD22] */

/* --- Wipers, Washers & Rain Sensor (M67, M58, M50, M05, M00) --- */
extern void headlamp_wash_init(uint8_t mode);               /* 0x799129 [E6:9129] */
extern void wiper_rear_init(uint8_t mode);                  /* 0x78999E [E2:999E] */
extern void wiper_front_wash_init(uint8_t mode);            /* 0x77D72F [DF:972F] */
extern void wiper_rain_fault_init(uint8_t mode);            /* 0x75FA0A [D7:BA0A] */
extern void wiper_lin_mon_init(uint8_t mode);               /* 0x75FE9F [D7:BE9F] */

/* --- Exterior & Interior Lighting (M51, M52, M53, M54, M47, M48, M40, M41, M42, M43, M28, M02) --- */
extern void als_twilight_init(uint8_t mode);                /* 0x77DDB8 [DF:9DB8] */
extern void int_courtesy_dim_init(uint8_t mode);            /* 0x77F262 [DF:B262] */
extern void int_dim_step_init(uint8_t mode);                /* 0x77F473 [DF:B473] */
extern void int_backlight_pwm_init(uint8_t mode);           /* 0x77F7FB [DF:B7FB] */
extern void ext_park_lamp_init(uint8_t mode);               /* 0x77A445 [DE:A445] */
extern void ext_brake_lamp_init(uint8_t mode);              /* 0x77B05C [DE:B05C] */
extern void ext_headlamp_init(uint8_t mode);                /* 0x774904 [DD:8904] */
extern void ext_reverse_lamp_init(uint8_t mode);            /* 0x774A1C [DD:8A1C] */
extern void ext_turn_hazard_init(uint8_t mode);             /* 0x7765B8 [DD:A5B8] */
extern void ext_rear_fog_init(uint8_t mode);                /* 0x776B83 [DD:AB83] */
extern void light_batt_saver_init(uint8_t mode);            /* 0x76F09C [DB:B09C] */
extern void ext_light_ind_init(uint8_t mode);               /* 0x75CA53 [D7:8A53] */

/* --- Central Locking, Alarm, Horn & Doors (M65, M57, M45, M29, M62) --- */
extern void alarm_sec_init(uint8_t mode);                   /* 0x7937A0 [E4:B7A0] */
extern void cdl_init(uint8_t mode);                         /* 0x788EBC [E2:8EBC] */
extern void horn_chirp_init(uint8_t mode);                  /* 0x77FE82 [DF:BE82] */
extern void door_ajar_init(uint8_t mode);                   /* 0x76F57E [DB:B57E] */
extern void aux_latch_init(uint8_t mode);                   /* 0x78B2C5 [E2:B2C5] */

/* --- PATS, ESCL & MyKey (M12, M13, M11, M04) --- */
extern void pats_auth_init(uint8_t mode);                   /* 0x7651F2 [D9:91F2] */
extern void mykey_profile_init(uint8_t mode);               /* 0x76BD47 [DA:BD47] */
extern void escl_init(uint8_t mode);                        /* 0x763A9C [D8:BA9C] */
extern void pats_interlock_init(uint8_t mode);              /* 0x75F5D6 [D7:B5D6] */

/* --- Manual A/C, Heated Glass & Auxiliary Heater (M24, M25, M26, M17, M19, M06) --- */
extern void ac_req_init(uint8_t mode);                      /* 0x76DC43 [DB:9C43] */
extern void ac_evap_temp_init(uint8_t mode);                /* 0x76DF3B [DB:9F3B] */
extern void ac_blower_init(uint8_t mode);                   /* 0x76E0D0 [DB:A0D0] */
extern void heated_glass_init(uint8_t mode);                /* 0x768887 [DA:8887] */
extern void aux_heater_sched_init(uint8_t mode);            /* 0x75F1A3 [D7:B1A3] */
extern void thermal_ctrl_init(uint8_t mode);                /* 0x75FCC6 [D7:BCC6] */

/* --- BMS, Smart Charging & Auto Start-Stop (M63, M64, M55, M56, M44, M32..37, M20, M21, M09) --- */
extern void batt_load_bal_init(uint8_t mode);               /* 0x78BD56 [E2:BD56] */
extern void batt_volt_mon_init(uint8_t mode);               /* 0x78BF33 [E2:BF33] */
extern void bms_cold_load_req_init(uint8_t mode);           /* 0x78BFA9 [E2:BFA9] */
extern void bms_load_shed_init(uint8_t mode);               /* 0x78775C [E1:B75C] */
extern void bms_batt_temp_init(uint8_t mode);               /* 0x77FC34 [DF:BC34] */
extern void bms_soc_init(uint8_t mode);                     /* 0x770CC0 [DC:8CC0] */
extern void bms_accum_init(uint8_t mode);                   /* 0x7716B4 [DC:96B4] */
extern void bms_hist_init(uint8_t mode);                    /* 0x7720F8 [DC:A0F8] */
extern void bms_lin_mon_init(uint8_t mode);                 /* 0x772511 [DC:A511] */
extern void bms_cfg_init(uint8_t mode);                     /* 0x772802 [DC:A802] */
extern void bms_sm_init(uint8_t mode);                      /* 0x772F76 [DC:AF76] */
extern void startstop_sup_init(uint8_t mode);               /* 0x773DD4 [DC:BDD4] */
extern void bms_est_init(uint8_t mode);                     /* 0x76D602 [DB:9602] */
extern void bms_adc_filter_init(uint8_t mode);              /* 0x76198A [D8:998A] */

/* --- Secondary / Utility Modules & Empty Stateless Stubs --- */
extern void sensor_fallback_init(uint8_t mode);             /* 0x789E9E [E2:9E9E] */
extern void pt_crank_cond_init(uint8_t mode);               /* 0x77FE69 [DF:BE69] */
extern void body_cfg_sm_init(uint8_t mode);                 /* 0x777FD6 [DD:BFD6] */
extern void eng_runtime_init(uint8_t mode);                 /* 0x76D9FE [DB:99FE] */
extern void ed62_arb_init(uint8_t mode);                    /* 0x76E4F0 [DB:A4F0] */
extern void nvm_hist_136f_init(uint8_t mode);               /* 0x76BF66 [DA:BF66] */
extern void spd_lock_gate_init(uint8_t mode);               /* 0x766EF7 [D9:AEF7] */
extern void ign_fwd_15e8_init(uint8_t mode);                /* 0x767E16 [D9:BE16] */
extern void sig_14bc_tx_init(uint8_t mode);                 /* 0x767E3E [D9:BE3E] */
extern void deb_1112_tx_init(uint8_t mode);                 /* 0x767F83 [D9:BF83] */
extern void sig_1126_tx_init(uint8_t mode);                 /* 0x761A28 [D8:9A28] */
extern void b1390_ctrl_init(uint8_t mode);                  /* 0x75FEE0 [D7:BEE0] */
extern void body_stateless_init_stub_E6_BFF9(uint8_t mode); /* 0x79BFF9 [E6:BFF9] */
extern void body_stateless_init_stub_DC_B200(uint8_t mode); /* 0x773200 [DC:B200] */
extern void body_stateless_init_stub_DC_B72C(uint8_t mode); /* 0x77372C [DC:B72C] */
extern void body_stateless_init_stub_DC_BFE3(uint8_t mode); /* 0x773FE3 [DC:BFE3] */
extern void body_stateless_init_stub_DB_BFF1(uint8_t mode); /* 0x76FFF1 [DB:BFF1] */

/* ========================================================================== */
/* External Body Application Periodic Tick() Prototypes (74 calls)            */
/* ========================================================================== */

/* Slot 0 (early power/mode ticks) */
extern void veh_mode_tick(void);            /* 0x7A3DEB [E8:BDEB] */
extern void ign_sw_arb_tick(void);          /* 0x79E497 [E7:A497] */
extern void pwr_mode_tick(void);            /* 0x79FE1D [E7:BE1D] */
extern void batt_volt_mon_tick(void);       /* 0x78BDEB [E2:BDEB] */
extern void crank_postrun_tick(void);       /* 0x78A903 [E2:A903] */
extern void pwr_shed_tick(void);            /* 0x75E618 [D7:A618] */

/* Slot 1 */
extern void door_ajar_tick(void);           /* 0x76F0C4 [DB:B0C4] */
extern void cdl_tick(void);                 /* 0x7886C0 [E2:86C0] */
extern void als_twilight_tick(void);        /* 0x77DCF2 [DF:9CF2] */
extern void int_backlight_pwm_tick(void);   /* 0x77F738 [DF:B738] */
extern void body_cfg_sm_tick(void);         /* 0x770768 [DC:8768] */
extern void bms_hist_tick(void);            /* 0x7720B5 [DC:A0B5] */
extern void eng_runtime_tick(void);         /* 0x76D75A [DB:975A] */
extern void ac_blower_tick(void);           /* 0x76DF8A [DB:9F8A] */
extern void nvm_hist_136f_tick(void);       /* 0x76BF36 [DA:BF36] */
extern void sig_14bc_tx_tick(void);         /* 0x761000 [D8:9000] */
extern void deb_1112_tx_tick(void);         /* 0x767E62 [D9:BE62] */
extern void bms_adc_filter_tick(void);      /* 0x761781 [D8:9781] */
extern void sig_1126_tx_tick(void);         /* 0x7619DD [D8:99DD] */
extern void escl_tick(void);                /* 0x76378E [D8:B78E] */
extern void can_redundant_mon_tick(void);   /* 0x76FFF7 [DB:BFF7] */
extern void pats_interlock_tick(void);      /* 0x75F1BC [D7:B1BC] */
extern void ext_reverse_lamp_tick(void);    /* 0x77492C [DD:892C] */

/* Slot 2 */
extern void crash_evt_tick(void);           /* 0x7899EC [E2:99EC] */
extern void alarm_sec_tick(void);           /* 0x78C000 [E3:8000] */
extern void aux_latch_tick(void);           /* 0x78B265 [E2:B265] */
extern void wiper_front_wash_tick(void);    /* 0x77D65C [DF:965C] */
extern void int_courtesy_dim_tick(void);    /* 0x77F173 [DF:B173] */
extern void int_dim_step_tick(void);        /* 0x77F44A [DF:B44A] */
extern void horn_chirp_tick(void);          /* 0x7796A3 [DE:96A3] */
extern void light_batt_saver_tick(void);    /* 0x76F008 [DB:B008] */
extern void pwm_volt_comp_tick(void);       /* 0x7612C1 [D8:92C1] */
extern void ext_headlamp_tick(void);        /* 0x774881 [DD:8881] */
extern void ext_park_lamp_tick(void);       /* 0x77A412 [DE:A412] */
extern void ext_rear_fog_tick(void);        /* 0x776B4A [DD:AB4A] */
extern void ext_brake_lamp_tick(void);      /* 0x77AFD2 [DE:AFD2] */
extern void ext_turn_hazard_tick(void);     /* 0x7764D5 [DD:A4D5] */
extern void ac_req_tick(void);              /* 0x76DC30 [DB:9C30] */
extern void ac_evap_temp_tick(void);        /* 0x76DE9A [DB:9E9A] */
extern void heated_glass_tick(void);        /* 0x768837 [DA:8837] */
extern void pats_auth_tick(void);           /* 0x76436B [D9:836B] */
extern void mykey_profile_tick(void);       /* 0x765F09 [D9:9F09] */
extern void spd_lock_gate_tick(void);       /* 0x766E7A [D9:AE7A] */
extern void ext_light_ind_tick(void);       /* 0x75C5CF [D7:85CF] */
extern void thermal_ctrl_tick(void);        /* 0x75FC18 [D7:BC18] */

/* Slot 3 */
extern void can_mon_c_tick(void);           /* 0x79A47C [E6:A47C] */
extern void can_mon_b_tick(void);           /* 0x79B722 [E6:B722] */
extern void can_mon_a_tick(void);           /* 0x794B8B [E5:8B8B] */
extern void veh_spd_tick(void);             /* 0x7A3FF9 [E8:BFF9] */
extern void ed62_arb_tick(void);            /* 0x76E0E8 [DB:A0E8] */
extern void ign_fwd_15e8_tick(void);        /* 0x767D3B [D9:BD3B] */

/* Slot 4 */
extern void pt_crank_cond_tick(void);       /* 0x79FFF9 [E7:BFF9] */

/* Slot 5 */
extern void batt_load_bal_tick(void);       /* 0x78B39B [E2:B39B] */
extern void bms_cold_load_req_tick(void);   /* 0x785246 [E1:9246] */
extern void bms_load_shed_tick(void);       /* 0x7871E3 [E1:B1E3] */
extern void aux_heater_sched_tick(void);    /* 0x76BFFB [DA:BFFB] */
extern void b1390_ctrl_tick(void);          /* 0x75885C [D6:885C] */

/* Slot 6 */
extern void headlamp_wash_tick(void);       /* 0x7990EF [E6:90EF] */
extern void wiper_rear_tick(void);          /* 0x78965D [E2:965D] */
extern void sensor_fallback_tick(void);     /* 0x789B6B [E2:9B6B] */
extern void bms_batt_temp_tick(void);       /* 0x778000 [DE:8000] */
extern void bms_alt_vref_tick(void);        /* 0x779C91 [DE:9C91] */
extern void bms_sm_tick(void);              /* 0x772DF3 [DC:ADF3] */
extern void alt_vset_out_tick(void);        /* 0x772FBB [DC:AFBB] */
extern void alt_vset_lut_tick(void);        /* 0x773597 [DC:B597] */
extern void startstop_sup_tick(void);       /* 0x76C000 [DB:8000] */
extern void chg_mode_tick(void);            /* 0x76D66A [DB:966A] */
extern void rtc_calendar_tick(void);        /* 0x77BFFB [DE:BFFB] */
extern void wiper_rain_fault_tick(void);    /* 0x75F61E [D7:B61E] */
extern void wiper_lin_mon_tick(void);       /* 0x758683 [D6:8683] */

/* Slot 7 */
extern void bms_cfg_tick(void);             /* 0x77262B [DC:A62B] */
extern void bms_est_tick(void);             /* 0x76C7CB [DB:87CB] */

/* Slot 8 */
extern void bms_soc_tick(void);             /* 0x770C37 [DC:8C37] */
extern void bms_accum_tick(void);           /* 0x770D13 [DC:8D13] */
extern void bms_lin_mon_tick(void);         /* 0x77212D [DC:A12D] */

/* ========================================================================== */
/* External Comms / Signal / Diagnostic Middleware Prototypes                 */
/* ========================================================================== */

/* Comms init routines (INFERRED status semantics; UNKNOWN internal details) */
extern uint8_t com_init_FD_9611(void);                                /* 0x7F5611 [FD:9611] */
extern int16_t com_init_FD_9FB8(void);                                /* 0x7F5FB8 [FD:9FB8] */
extern uint8_t com_init_EB_A878(uint8_t status_flag, uint16_t code);  /* 0x7AE878 [EB:A878] */
extern void    com_init_FD_A092(void);                                /* 0x7F6092 [FD:A092] */
extern void    com_init_F6_B77F(void);                                /* 0x7DB77F [F6:B77F] */
extern void    com_init_FD_959C(void);                                /* 0x7F559C [FD:959C] */
extern void    com_init_F9_AAC9(void);                                /* 0x7E6AC9 [F9:AAC9] */

/* Comms main-tick routines */
extern void    com_tick_FC_928B(void);                                /* 0x7F128B [FC:928B] */
extern void    com_tick_FC_894B(void);                                /* 0x7F094B [FC:894B] */
extern void    com_tick_FC_A591(void);                                /* 0x7F2591 [FC:A591] */
extern void    com_tick_FC_9603(void);                                /* 0x7F1603 [FC:9603] */
extern int16_t com_tick_FC_AD35(void);                                /* 0x7F2D35 [FC:AD35] (reads 0x1F90) */
extern void    com_tick_F9_BD21(void);                                /* 0x7E7D21 [F9:BD21] (clears ~60 signal buffers) */
extern void    com_tick_FD_A562(void);                                /* 0x7F6562 [FD:A562] */
extern void    com_tick_FB_ABDC(void);                                /* 0x7EEBDC [FB:ABDC] */
extern void    com_tick_FD_94FC(void);                                /* 0x7F54FC [FD:94FC] */
extern void    com_tick_F6_B4C4(void);                                /* 0x7DB4C4 [F6:B4C4] */
extern void    com_tick_F8_956C(void);                                /* 0x7E156C [F8:956C] */

/* Comms slot 0..6 routines (PPAGE 0xF6 / 0xF8) */
extern void    com_tick_F6_B4CD(void);                                /* 0x7DB4CD [F6:B4CD] */
extern void    com_tick_F6_B4CE(void);                                /* 0x7DB4CE [F6:B4CE] */
extern void    com_tick_F6_B4CF(void);                                /* 0x7DB4CF [F6:B4CF] */
extern void    com_tick_F6_B4D0(void);                                /* 0x7DB4D0 [F6:B4D0] */
extern void    com_tick_F8_AD66(void);                                /* 0x7E2D66 [F8:AD66] */
extern void    com_tick_F8_B6F8(void);                                /* 0x7E36F8 [F8:B6F8] */
extern void    com_tick_F6_B5F6(void);                                /* 0x7DB5F6 [F6:B5F6] */
extern void    com_tick_F8_B09C(void);                                /* 0x7E309C [F8:B09C] */
extern void    com_tick_F6_B6F9(void);                                /* 0x7DB6F9 [F6:B6F9] */
extern void    com_tick_F6_B6FE(void);                                /* 0x7DB6FE [F6:B6FE] */

/* ========================================================================== */
/* 1. Far Memset Utility (PPAGE 0xFD)                                         */
/* ========================================================================== */

/**
 * @brief Fills `len` bytes at `dst` with `val` and returns `dst`.
 *
 * Original symbol: lib_memset_far @ 0x7F421A [FD:821A] (CONFIRMED)
 * Calling convention (CodeWarrior HCS12X far call):
 *   CALL 0x821A, 0xFD -> RTC
 *   In:  [0x5, SP] = dst, [0x4, SP] = val, D = len
 *   Out: D = dst
 *
 * Note: Also declared in bcm_fixed_upper.h as `far_memset_FD_821A()` (called
 * by StartOS to fill Task 1 stack 0x6E41..0x7142 with 0x55).
 *
 * @param dst Destination byte buffer.
 * @param val Byte fill value.
 * @param len Number of bytes to fill.
 * @return Original `dst` pointer.
 */
void *lib_memset_far(void *dst, uint8_t val, uint16_t len)
{
    uint8_t *cursor = dst;

    while (len > 0u) {
        *cursor++ = val;
        len--;
    }
    return dst;
}

/* ========================================================================== */
/* 2. Body Application Initialization Dispatcher (PPAGE 0xE8)                 */
/* ========================================================================== */

/**
 * @brief Initializes all 75 body-application feature modules in fixed startup
 *        order, passing `mode = 1` (cold/normal init) to each module.
 *
 * Original symbol: sched_app_modules_init @ 0x7A3851 [E8:B851] (CONFIRMED)
 * Calling convention: CALL 0xB851, 0xE8 -> RTC
 * Caller: sched_main_timeslice (D6:8C59) during Task 1 startup state.
 */
void sched_app_modules_init(void)
{
    const uint8_t init_mode = 1u;

    /* --- Core Vehicle Mode, Ignition & Power Mode --- */
    veh_mode_init(init_mode);                   /* M73: Vehicle Mode (0=Norm/3=Transp/5=Crash) */
    ign_sw_arb_init(init_mode);                 /* M70: Ignition / Start-Stop Switch Arbiter */
    pwr_mode_init(init_mode);                   /* M71: Central Power Mode (0x1310) */

    /* --- Headlamp Washer & CAN Supervision --- */
    headlamp_wash_init(init_mode);              /* M67: Headlamp Washer */
    can_mon_b_init(init_mode);                  /* M69: CAN Missing-Msg Group B */
    can_mon_a_init(init_mode);                  /* M66: CAN Missing-Msg Group A */

    /* --- Security, Locking, Rear Wiper & Crash/Fallback --- */
    alarm_sec_init(init_mode);                  /* M65: Anti-Theft Alarm & Siren */
    cdl_init(init_mode);                        /* M57: Central Door Locking */
    wiper_rear_init(init_mode);                 /* M58: Rear Wiper & Reverse Auto-Wipe */
    crash_evt_init(init_mode);                  /* M59: RCM Crash Signal Detector */
    sensor_fallback_init(init_mode);            /* M60: Sensor Timeout & Fallback */
    crank_postrun_init(init_mode);              /* M61: Starter Inhibit & Post-Run Relay */

    /* --- Early Battery / BMS Monitors --- */
    batt_load_bal_init(init_mode);              /* M63: Battery / Alternator Power Balance */
    batt_volt_mon_init(init_mode);              /* M64: Battery Voltage EMA & Histogram */
    bms_cold_load_req_init(init_mode);          /* M55: Cold-Ambient Load Enable Request */
    bms_load_shed_init(init_mode);              /* M56: BMS Load-Shedding State Machine */

    /* --- Front Wiper, ALS & Interior Lighting --- */
    wiper_front_wash_init(init_mode);           /* M50: Front Wiper, LIN Rain & Washer */
    als_twilight_init(init_mode);               /* M51: Ambient Light Sensor & Twilight */
    int_courtesy_dim_init(init_mode);           /* M52: Interior Courtesy Theatre-Dimming */
    int_dim_step_init(init_mode);               /* M53: 32-Step Dimming Stepper */
    int_backlight_pwm_init(init_mode);          /* M54: Switch Backlight PWM */

    /* --- Vehicle Speed, Battery Temp, Crank Cond & Horn --- */
    veh_spd_init(init_mode);                    /* M74: Vehicle Speed Conditioning */
    bms_batt_temp_init(init_mode);              /* M44: Battery Thermal Model */
    pt_crank_cond_init(init_mode);              /* M72: Crank-Mode CAN Conditioner */
    horn_chirp_init(init_mode);                 /* M45: Horn & RKE/Alarm Chirp */
    body_stateless_init_stub_E6_BFF9(init_mode);/* Empty stateless init stub */

    /* --- Exterior Lighting & Body Config State Machine --- */
    ext_park_lamp_init(init_mode);              /* M47: Position / Parking Lamps */
    ext_brake_lamp_init(init_mode);             /* M48: Stop Lamps & EBL */
    ext_headlamp_init(init_mode);               /* M40: Low Beam, DRL, Autolamp & Front Fog */
    ext_reverse_lamp_init(init_mode);           /* M41: Reversing Lamp */
    ext_turn_hazard_init(init_mode);            /* M42: Turn Signals & Hazard Flasher */
    ext_rear_fog_init(init_mode);               /* M43: Rear Fog & Aux Marker Lamps */
    body_cfg_sm_init(init_mode);                /* M31: 7-Channel CCC Config State Machine */

    /* --- BMS Core, Smart Charging & Auto Start-Stop --- */
    bms_soc_init(init_mode);                    /* M32: SOC Thresholds & ASS Edge Counters */
    bms_accum_init(init_mode);                  /* M33: Charge / ASS Energy Accumulators */
    bms_hist_init(init_mode);                   /* M34: BMS Telemetry Histograms */
    bms_lin_mon_init(init_mode);                /* M35: LIN BMS Fault & Comm Monitor */
    bms_cfg_init(init_mode);                    /* M36: Battery Type/Capacity & OCV */
    bms_sm_init(init_mode);                     /* M37: Smart Regenerative Charging SM */
    body_stateless_init_stub_DC_B200(init_mode);/* Empty stateless init stub (M38) */
    body_stateless_init_stub_DC_B72C(init_mode);/* Empty stateless init stub (M39) */
    startstop_sup_init(init_mode);              /* M20: Auto Start-Stop Supervisor */
    bms_est_init(init_mode);                    /* M21: BMS Charge/Discharge Readiness */
    body_stateless_init_stub_DC_BFE3(init_mode);/* Empty stateless init stub (M22) */

    /* --- Engine Runtime, Climate (A/C) & Battery Saver --- */
    eng_runtime_init(init_mode);                /* M23: Engine Runtime Conditioner */
    ac_req_init(init_mode);                     /* M24: Manual A/C Request & Blower Relay */
    ac_evap_temp_init(init_mode);               /* M25: A/C Evaporator Temp NTC Lookup */
    ac_blower_init(init_mode);                  /* M26: Manual A/C Blower / PTC PWM */
    ed62_arb_init(init_mode);                   /* M27: CCC 0xED62 TPMS/DDS Arbiter */
    light_batt_saver_init(init_mode);           /* M28: Lamp-Left-On & Battery Saver */
    door_ajar_init(init_mode);                  /* M29: Door / Hood / Trunk Ajar Switches */

    /* --- Heated Glass, PATS, MyKey, RTC & Signal Conditioners --- */
    heated_glass_init(init_mode);               /* M17: Heated Windshield, Rear & Mirrors */
    pats_auth_init(init_mode);                  /* M12: PATS / RKE / PEPS Auth Engine */
    mykey_profile_init(init_mode);              /* M13: MyKey Driver Profile Manager */
    nvm_hist_136f_init(init_mode);              /* M18: Global Open/Close NVM History */
    spd_lock_gate_init(init_mode);              /* M14: Speed-Gated Roof/Global Control */
    rtc_calendar_init(init_mode);               /* M49: Real-Time Clock & Calendar */
    ign_fwd_15e8_init(init_mode);               /* M15: Ignition/NVM Forwarder to 0x1373 */
    sig_14bc_tx_init(init_mode);                /* M07: 0x14BC -> CAN 0x1316 Conditioner */
    deb_1112_tx_init(init_mode);                /* M16: 0x1112:10 Debouncer -> CAN 0x1316 */
    body_stateless_init_stub_DB_BFF1(init_mode);/* Empty stateless init stub */

    /* --- BMS ADC Filter, ESCL, Redundant CAN & Secondary Modules --- */
    bms_adc_filter_init(init_mode);             /* M09: Power-Status & ADC Channel Scaler */
    sig_1126_tx_init(init_mode);                /* M10: 0x1126:02 -> CAN 0x131B Conditioner */
    escl_init(init_mode);                       /* M11: Electronic Steering Column Lock */
    can_redundant_mon_init(init_mode);          /* M30: Dual Redundant CAN Counter Monitor */
    ext_light_ind_init(init_mode);              /* M02: Exterior Lighting / Fog Telltale */
    pwr_shed_init(init_mode);                   /* M03: Electrical Power Budget & Shedding */
    aux_heater_sched_init(init_mode);           /* M19: Scheduled Aux Parking Heater (FFH) */
    pats_interlock_init(init_mode);             /* M04: PATS Speed & Ignition Interlock */
    wiper_rain_fault_init(init_mode);           /* M05: Front Wiper / Rain LIN Debouncer */
    thermal_ctrl_init(init_mode);               /* M06: Climate / Thermal LUT & Switch */
    wiper_lin_mon_init(init_mode);              /* M00: Front Wiper LIN / BMS Event Mon */
    b1390_ctrl_init(init_mode);                 /* M01: B1390:83 / 0x1519 Switch Debounce */
    can_mon_c_init(init_mode);                  /* M68: CAN Missing-Msg Group C */
    aux_latch_init(init_mode);                  /* M62: Aux Output & Wakeup Flag Latch */
}

/* ========================================================================== */
/* 3. Body Application Periodic Slot Dispatchers (PPAGE 0xE8, Slots 0..8)     */
/* ========================================================================== */

/**
 * @brief Periodic app feature slot 0 (6 callees: core vehicle/power mode,
 *        ignition arbitration, battery voltage, crank post-run, power shedding).
 *
 * Original symbol: sched_app_slot_0_early @ 0x7A3A14 [E8:BA14] (CONFIRMED)
 * Note: Omitted from group4_app_com_dispatchers.c; reconstructed from disasm/pages/page_E8.asm.
 * Calling convention: CALL 0xBA14, 0xE8 -> RTC
 */
void sched_app_slot_0_early(void)
{
    veh_mode_tick();        /* M73: Vehicle Mode Manager */
    ign_sw_arb_tick();      /* M70: Ignition / Start-Stop Switch Arbitrator */
    pwr_mode_tick();        /* M71: Central Power Mode State Machine */
    batt_volt_mon_tick();   /* M64: Battery Voltage Filter & Histogram */
    crank_postrun_tick();   /* M61: Starter Inhibit & Post-Run Relay */
    pwr_shed_tick();        /* M03: Electrical Power Budget & Load Shedding */
}

/**
 * @brief Periodic app feature slot 1 (17 callees: doors/CDL, ALS/backlight,
 *        BMS hist/ADC, ESCL/PATS interlock, redundant CAN, reversing lamp).
 *
 * Original symbol: sched_app_slot_1 @ 0x7A3A2D [E8:BA2D] (CONFIRMED)
 * Calling convention: CALL 0xBA2D, 0xE8 -> RTC
 */
void sched_app_slot_1(void)
{
    door_ajar_tick();           /* M29: Door, Hood & Trunk Ajar Switches */
    cdl_tick();                 /* M57: Central Door Locking */
    als_twilight_tick();        /* M51: Ambient Light Sensor & Twilight */
    int_backlight_pwm_tick();   /* M54: Interior Switch Backlight PWM */
    body_cfg_sm_tick();         /* M31: 7-Channel CCC Config State Machine */
    bms_hist_tick();            /* M34: BMS Battery Telemetry Histograms */
    eng_runtime_tick();         /* M23: Engine Runtime Conditioner */
    ac_blower_tick();           /* M26: Manual A/C Blower / PTC PWM */
    nvm_hist_136f_tick();       /* M18: Global Open/Close NVM History */
    sig_14bc_tx_tick();         /* M07: 0x14BC -> CAN 0x1316 Conditioner */
    deb_1112_tx_tick();         /* M16: 0x1112:10 Debouncer -> CAN 0x1316 */
    bms_adc_filter_tick();      /* M09: Power-Status & ADC Channel Scaler */
    sig_1126_tx_tick();         /* M10: 0x1126:02 -> CAN 0x131B Conditioner */
    escl_tick();                /* M11: Electronic Steering Column Lock */
    can_redundant_mon_tick();   /* M30: Dual Redundant CAN Counter Monitor */
    pats_interlock_tick();      /* M04: PATS Speed & Ignition Interlock */
    ext_reverse_lamp_tick();    /* M41: Reversing Lamp Control */
}

/**
 * @brief Periodic app feature slot 2 (22 callees: crash/alarm, front wiper,
 *        interior/exterior lighting, A/C, heated glass, PATS/MyKey, thermal).
 *
 * Original symbol: sched_app_slot_2 @ 0x7A3A72 [E8:BA72] (CONFIRMED)
 * Calling convention: CALL 0xBA72, 0xE8 -> RTC
 */
void sched_app_slot_2(void)
{
    crash_evt_tick();           /* M59: RCM Crash Signal Detector */
    alarm_sec_tick();           /* M65: Anti-Theft Perimeter/Volumetric Alarm */
    aux_latch_tick();           /* M62: Aux Output & Wakeup Flag Latch */
    wiper_front_wash_tick();    /* M50: Front Wiper, LIN Rain & Washer */
    int_courtesy_dim_tick();    /* M52: Interior Courtesy Theatre-Dimming */
    int_dim_step_tick();        /* M53: 32-Step Illumination Dimming Stepper */
    horn_chirp_tick();          /* M45: Horn & RKE/Alarm Chirp */
    light_batt_saver_tick();    /* M28: Lamp-Left-On & Battery Saver */
    pwm_volt_comp_tick();       /* M08: Voltage-Compensated Bulb PWM Scaler */
    ext_headlamp_tick();        /* M40: Low Beam, DRL, Autolamp & Front Fog */
    ext_park_lamp_tick();       /* M47: Position / Parking Lamps */
    ext_rear_fog_tick();        /* M43: Rear Fog & Aux Marker Lamps */
    ext_brake_lamp_tick();      /* M48: Stop Lamps & EBL */
    ext_turn_hazard_tick();     /* M42: Turn Signals & Hazard Flasher */
    ac_req_tick();              /* M24: Manual A/C Request & Blower Relay */
    ac_evap_temp_tick();        /* M25: A/C Evaporator Temp NTC Lookup */
    heated_glass_tick();        /* M17: Heated Windshield, Rear & Mirrors */
    pats_auth_tick();           /* M12: PATS / RKE / PEPS Key Auth Engine */
    mykey_profile_tick();       /* M13: MyKey Driver Profile Manager */
    spd_lock_gate_tick();       /* M14: Speed-Gated Roof/Global Control */
    ext_light_ind_tick();       /* M02: Exterior Lighting / Fog Telltale */
    thermal_ctrl_tick();        /* M06: Climate / Thermal LUT & Switch */
}

/**
 * @brief Periodic app feature slot 3 (6 callees: 3-group CAN missing-message
 *        supervision, vehicle speed conditioning, ED62 arbiter, 0x15E8 forwarder).
 *
 * Original symbol: sched_app_slot_3 @ 0x7A3ACB [E8:BACB] (CONFIRMED)
 * Calling convention: CALL 0xBACB, 0xE8 -> RTC
 */
void sched_app_slot_3(void)
{
    can_mon_c_tick();       /* M68: CAN Missing-Msg Group C */
    can_mon_b_tick();       /* M69: CAN Missing-Msg Group B */
    can_mon_a_tick();       /* M66: CAN Missing-Msg Group A */
    veh_spd_tick();         /* M74: Vehicle Speed Conditioning & Motion Flag */
    ed62_arb_tick();        /* M27: CCC 0xED62 TPMS/DDS Arbiter */
    ign_fwd_15e8_tick();    /* M15: Ignition/NVM Forwarder to 0x1373 */
}

/**
 * @brief Periodic app feature slot 4 (1 callee: crank-mode CAN conditioner).
 *
 * Original symbol: sched_app_slot_4 @ 0x7A3AE4 [E8:BAE4] (CONFIRMED)
 * Calling convention: CALL 0xBAE4, 0xE8 -> RTC
 */
void sched_app_slot_4(void)
{
    pt_crank_cond_tick();   /* M72: Crank-Mode CAN Signal Conditioner */
}

/**
 * @brief Periodic app feature slot 5 (5 callees: power balance, BMS load shed,
 *        scheduled FFH parking heater, B1390 switch debounce).
 *
 * Original symbol: sched_app_slot_5 @ 0x7A3AE9 [E8:BAE9] (CONFIRMED)
 * Calling convention: CALL 0xBAE9, 0xE8 -> RTC
 */
void sched_app_slot_5(void)
{
    batt_load_bal_tick();       /* M63: Battery / Alternator Power Balance */
    bms_cold_load_req_tick();   /* M55: Cold-Ambient Load Enable Request */
    bms_load_shed_tick();       /* M56: BMS Load-Shedding State Machine */
    aux_heater_sched_tick();    /* M19: Scheduled Aux Parking Heater (FFH) */
    b1390_ctrl_tick();          /* M01: B1390:83 / 0x1519 Switch Debounce */
}

/**
 * @brief Periodic app feature slot 6 (13 callees: headlamp wash, rear wiper,
 *        sensor fallback, BMS thermal/voltage/charge SM, ASS, RTC, wiper LIN).
 *
 * Original symbol: sched_app_slot_6 @ 0x7A3AFE [E8:BAFE] (CONFIRMED)
 * Calling convention: CALL 0xBAFE, 0xE8 -> RTC
 */
void sched_app_slot_6(void)
{
    headlamp_wash_tick();       /* M67: Headlamp Washer Control */
    wiper_rear_tick();          /* M58: Rear Wiper & Reverse Auto-Wipe */
    sensor_fallback_tick();     /* M60: Sensor Timeout & Fallback */
    bms_batt_temp_tick();       /* M44: BMS Battery Thermal Model */
    bms_alt_vref_tick();        /* M46: BMS Fallback Alternator Setpoint */
    bms_sm_tick();              /* M37: Smart Regenerative Charging SM */
    alt_vset_out_tick();        /* M38: Alternator Target Voltage Output */
    alt_vset_lut_tick();        /* M39: Alternator Target Voltage 2D LUTs */
    startstop_sup_tick();       /* M20: Auto Start-Stop Supervisor */
    chg_mode_tick();            /* M22: Smart Charging Load Mode Arbiter */
    rtc_calendar_tick();        /* M49: Real-Time Clock & Calendar */
    wiper_rain_fault_tick();    /* M05: Front Wiper / Rain LIN Debouncer */
    wiper_lin_mon_tick();       /* M00: Front Wiper LIN / BMS Event Mon */
}

/**
 * @brief Periodic app feature slot 7 (2 callees: BMS battery config & readiness).
 *
 * Original symbol: sched_app_slot_7 @ 0x7A3B33 [E8:BB33] (CONFIRMED)
 * Calling convention: CALL 0xBB33, 0xE8 -> RTC
 */
void sched_app_slot_7(void)
{
    bms_cfg_tick();     /* M36: BMS Battery Type/Capacity & OCV */
    bms_est_tick();     /* M21: BMS Charge/Discharge Readiness Estimator */
}

/**
 * @brief Periodic app feature slot 8 (3 callees: BMS SOC, energy accumulators,
 *        and LIN BMS sensor fault monitor).
 *
 * Original symbol: sched_app_slot_8 @ 0x7A3B3C [E8:BB3C] (CONFIRMED)
 * Calling convention: CALL 0xBB3C, 0xE8 -> RTC
 */
void sched_app_slot_8(void)
{
    bms_soc_tick();     /* M32: BMS SOC Thresholds & ASS Edge Counters */
    bms_accum_tick();   /* M33: BMS Charge / ASS Energy Accumulators */
    bms_lin_mon_tick(); /* M35: BMS LIN Sensor Fault & Comm Monitor */
}

/* ========================================================================== */
/* 4. Comms / Signal / Diagnostic Middleware Dispatchers (PPAGE 0xFD)         */
/* ========================================================================== */

/**
 * @brief Initializes the communications, signal, and diagnostic middleware
 *        stack during startup.
 *
 * Original symbol: sched_com_init @ 0x7F53D2 [FD:93D2] (CONFIRMED control flow)
 * Calling convention: CALL 0x93D2, 0xFD -> RTC
 *
 * Verified behavior:
 *   1. Runs `com_init_FD_9611()`; if 0 (failure), logs code 0x2A30 via `com_init_EB_A878(1, 0x2A30)`.
 *   2. Runs `com_init_FD_9FB8()`; if 0 (failure), logs code 0x2A31 via `com_init_EB_A878(1, 0x2A31)`.
 *   3. Clears comms-active flags (`g_app_com_flags_14BF:0x10`, `g_task2_com_status_37FD:0x04`)
 *      and latches initial `g_power_mode_1310` into `g_com_prev_power_mode_3918`.
 *   4. Invokes the four middleware initialization routines (`FD:A092`, `F6:B77F`, `FD:959C`, `F9:AAC9`).
 */
void sched_com_init(void)
{
    if (com_init_FD_9611() == 0u) {
        com_init_EB_A878(1u, COM_INIT_ERR_SUBSYS);
    }

    if (com_init_FD_9FB8() == 0) {
        com_init_EB_A878(1u, COM_INIT_ERR_CFG);
    }

    g_app_com_flags_14BF   &= ~COM_FLAG_14BF_ACTIVE;
    g_task2_com_status_37FD &= ~COM_FLAG_37FD_ACTIVE;
    g_com_prev_power_mode_3918 = g_power_mode_1310;

    com_init_FD_A092();
    com_init_F6_B77F();
    com_init_FD_959C();
    com_init_F9_AAC9();
}

/**
 * @brief Main periodic tick for the communications/signal/diagnostic
 *        middleware state machine.
 *
 * Original symbol: sched_com_tick @ 0x7F5417 [FD:9417] (CONFIRMED control flow)
 * Calling convention: CALL 0x9417, 0xFD -> RTC
 *
 * Verified behavior (cross-checked against disasm/pages/page_FD.asm):
 *   - Runs early tick helpers (`FC:928B`, conditional `FC:894B`, `FC:A591`, `FC:9603`)
 *     and samples current comms state via `com_tick_FC_AD35()` (`0x1F90`).
 *   - On exit from `COM_STATE_STANDBY` (`1`), clears `g_com_cycle_started_1F54`
 *     and, if the new state is not `2`, sets `g_com_state_exit_flag_3913 = 1`.
 *   - When `com_state >= 2`, sets `g_app_com_flags_14BF:0x10` and `g_task2_com_status_37FD:0x04`.
 *     When `com_state <= 1`, clears both active flags and, if transitioning down
 *     from `prev_state >= 2`, calls `com_tick_F9_BD21()` (clears RX signal buffers).
 *   - Updates `g_com_prev_state_1F52 = com_state` and executes trailing ticks
 *     (`FD:A562`, `FB:ABDC`, `FD:94FC`, `FD:959C`, `F6:B4C4`, `F8:956C`).
 */
void sched_com_tick(void)
{
    int16_t com_state;

    com_tick_FC_928B();

    if (g_com_cycle_started_1F54 == 1u) {
        com_tick_FC_894B();
    } else {
        g_com_cycle_started_1F54 = 1u;
    }

    com_tick_FC_A591();
    com_tick_FC_9603();
    com_state = com_tick_FC_AD35();

    if ((g_com_prev_state_1F52 == COM_STATE_STANDBY) && (com_state != COM_STATE_STANDBY)) {
        g_com_cycle_started_1F54 = 0u;
        if (com_state != COM_STATE_ACTIVE_MIN) {
            g_com_state_exit_flag_3913 = 1u;
        }
    }

    if (com_state < COM_STATE_ACTIVE_MIN) {
        g_app_com_flags_14BF    &= ~COM_FLAG_14BF_ACTIVE;
        g_task2_com_status_37FD &= ~COM_FLAG_37FD_ACTIVE;
        if (g_com_prev_state_1F52 >= COM_STATE_ACTIVE_MIN) {
            /* INFERRED: Falling edge (active -> standby/off) clears RX signal shadow buffers */
            com_tick_F9_BD21();
        }
    } else {
        g_app_com_flags_14BF    |= COM_FLAG_14BF_ACTIVE;
        g_task2_com_status_37FD |= COM_FLAG_37FD_ACTIVE;
    }

    g_com_prev_state_1F52 = com_state;

    com_tick_FD_A562();
    com_tick_FB_ABDC();
    com_tick_FD_94FC();
    com_init_FD_959C();
    com_tick_F6_B4C4();
    com_tick_F8_956C();
}

/**
 * @brief Periodic comms/signal dispatcher slot 0 (1 callee -> F6:B4CD).
 *
 * Original symbol: sched_com_slot_0 @ 0x7F5499 [FD:9499] (CONFIRMED)
 * Calling convention: CALL 0x9499, 0xFD -> RTC
 */
void sched_com_slot_0(void)
{
    com_tick_F6_B4CD();
}

/**
 * @brief Periodic comms/signal dispatcher slot 1 (1 callee -> F6:B4CE).
 *
 * Original symbol: sched_com_slot_1 @ 0x7F549E [FD:949E] (CONFIRMED)
 * Calling convention: CALL 0x949E, 0xFD -> RTC
 */
void sched_com_slot_1(void)
{
    com_tick_F6_B4CE();
}

/**
 * @brief Periodic comms/signal dispatcher slot 2 (1 callee -> F6:B4CF).
 *
 * Original symbol: sched_com_slot_2 @ 0x7F54A3 [FD:94A3] (CONFIRMED)
 * Calling convention: CALL 0x94A3, 0xFD -> RTC
 */
void sched_com_slot_2(void)
{
    com_tick_F6_B4CF();
}

/**
 * @brief Periodic comms/signal dispatcher slot 3 (3 callees -> F6:B4D0, F8:AD66, F8:B6F8).
 *
 * Original symbol: sched_com_slot_3 @ 0x7F54A8 [FD:94A8] (CONFIRMED)
 * Calling convention: CALL 0x94A8, 0xFD -> RTC
 */
void sched_com_slot_3(void)
{
    com_tick_F6_B4D0();
    com_tick_F8_AD66();
    com_tick_F8_B6F8();
}

/**
 * @brief Periodic comms/signal dispatcher slot 4 (2 callees -> F6:B5F6, F8:B09C).
 *
 * Original symbol: sched_com_slot_4 @ 0x7F54B5 [FD:94B5] (CONFIRMED)
 * Calling convention: CALL 0x94B5, 0xFD -> RTC
 */
void sched_com_slot_4(void)
{
    com_tick_F6_B5F6();
    com_tick_F8_B09C();
}

/**
 * @brief Periodic comms/signal dispatcher slot 5 (1 callee -> F6:B6F9).
 *
 * Original symbol: sched_com_slot_5 @ 0x7F54BE [FD:94BE] (CONFIRMED)
 * Calling convention: CALL 0x94BE, 0xFD -> RTC
 */
void sched_com_slot_5(void)
{
    com_tick_F6_B6F9();
}

/**
 * @brief Periodic comms/signal dispatcher slot 6 (1 callee -> F6:B6FE).
 *
 * Original symbol: sched_com_slot_6 @ 0x7F54C3 [FD:94C3] (CONFIRMED)
 * Calling convention: CALL 0x94C3, 0xFD -> RTC
 */
void sched_com_slot_6(void)
{
    com_tick_F6_B6FE();
}
