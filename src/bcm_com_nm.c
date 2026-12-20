/**
 * @file bcm_com_nm.c
 * @brief Reverse-engineered Communications, ISO-TP (ISO 15765-2), UDS
 *        (ISO 14229), Diagnostic Event Manager (DEM / 246-DTC engine), and
 *        Diagnostic Reset Middleware for Ford Focus MK3 (MY2012) BCMii
 *        (BV6N-14C094-AS.VBF).
 *
 * Covers all 15 functions in disasm/decompiled_comms/group_c2_com_nm.c
 * (Depth 5 callees of sched_com_init @ FD:93D2 and sched_com_tick @ FD:9417):
 *   - Middleware Initialization (PPAGE 0xFD, 0xEB, 0xF9):
 *       1.  com_init_FD_9611  @ 0x7F5611 [FD:5611 / call FD:9611] (CONFIRMED)
 *       2.  com_init_EB_A878  @ 0x7AE878 [EB:A878]                (CONFIRMED)
 *       3.  com_init_FD_9FB8  @ 0x7F5FB8 [FD:5FB8 / call FD:9FB8] (CONFIRMED)
 *       4.  com_init_FD_A092  @ 0x7F6092 [FD:6092 / call FD:A092] (CONFIRMED)
 *       5.  com_init_FD_959C  @ 0x7F559C [FD:559C / call FD:959C] (CONFIRMED)
 *       6.  com_init_F9_AAC9  @ 0x7E6AC9 [F9:AAC9]                (CONFIRMED)
 *   - ISO-TP, UDS Server, DTC Queue & Reset Tick Handlers (PPAGE 0xFC, 0xF9, 0xFD, 0xFB):
 *       7.  com_tick_FC_928B  @ 0x7F128B [FC:928B]                (CONFIRMED — switch @ 0x7F1296 decoded)
 *       8.  com_tick_FC_894B  @ 0x7F094B [FC:894B]                (CONFIRMED — switches @ 0x7F0956, 0x7F0CE1 decoded)
 *       9.  com_tick_FC_A591  @ 0x7F2591 [FC:A591]                (CONFIRMED — switches @ 0x7F267A..0x7F2B6A decoded)
 *       10. com_tick_FC_9603  @ 0x7F1603 [FC:9603]                (CONFIRMED — switch @ 0x7F16A5 decoded)
 *       11. com_tick_FC_AD35  @ 0x7F2D35 [FC:AD35]                (CONFIRMED)
 *       12. com_tick_F9_BD21  @ 0x7E7D21 [F9:BD21]                (CONFIRMED)
 *       13. com_tick_FD_A562  @ 0x7F6562 [FD:6562 / call FD:A562] (CONFIRMED — switch @ 0x7F65E7 decoded)
 *       14. com_tick_FB_ABDC  @ 0x7EEBDC [FB:ABDC]                (CONFIRMED — switch @ 0x7EEBE9 decoded)
 *       15. com_tick_FD_94FC  @ 0x7F54FC [FD:54FC / call FD:94FC] (CONFIRMED)
 *
 * Memory map & addressing notes:
 *   - Under Reset_Entry MMCCTL1 = 0x0F (RAMHM=1, ROMHM=1, RPAGE=0xF9):
 *       - Local 0x1000..0x1FFF : Paged RAM RPAGE=0xF9 (global 0x0F9000..0x0F9FFF).
 *       - Local 0x2000..0x3FFF : Fixed RAM            (global 0x0FE000..0x0FFFFF).
 *       - Local 0x4000..0x7FFF : Remapped internal RAM(global 0x0FC000..0x0FFFFF).
 *         (Ghidra assumed ROMHM=0 and mislabeled 0x1000..0x1FFF as RPAGE=0xFD
 *          and 0x4000..0x7FFF as Flash PPAGE 0xFD.)
 *   - GPAGE = 0x7D accesses Flash PPAGE 0xF4..0xF7 (global 0x7D0000..0x7DFFFF),
 *     housing UDS/ISO-TP parameters (0x7D:1300..133E) and the 246-DTC table
 *     (0x7D:20AF..20F6, 0x7D:22E4, 0x7D:2345).
 *   - GPAGE = 0x0F accesses internal RAM (0x0F9F56..0x0F9F8D = local 0x1F56..0x1F8D).
 *
 * Evidence Rubric:
 *   - CONFIRMED : Exact instruction sequence, decoded switch tables, GPAGE/RAM
 *                 addresses, and call targets verified in disasm/pages/page_*.asm
 *                 and extracted/ghidra_bins/FLASH_PF4_9300.bin.
 *   - INFERRED  : High-level semantic labels for uninspected callee stubs and
 *                 diagnostic state sub-codes.
 *   - UNKNOWN   : Exact internal behavior of external callbacks invoked via
 *                 cw_call_ind or deep helper stubs outside group_c2_com_nm.c.
 */

#include "bcm_fixed_upper.h"
#include "bcm_structs.h"

/* ========================================================================== */
/* Named Constants & Protocol Definitions                                     */
/* ========================================================================== */

/* Power mode & vehicle mode thresholds (from 0x130F / 0x1310) */
#define VEH_MODE_NORMAL              0u
#define VEH_MODE_FACTORY_1           1u
#define VEH_MODE_TRANSPORT           3u
#define POWER_MODE_OFF               0u
#define POWER_MODE_IGN_ON_MIN        6u
#define POWER_MODE_CRANK             9u
#define POSTCRANK_HOLDOFF_TICKS      0x33u  /* 51 ticks (~510 ms) */

/* UDS Diagnostic Sessions (g_uds_session_1F90 @ 0x1F90) */
#define UDS_SESSION_DEFAULT          1
#define UDS_SESSION_PROGRAMMING      2
#define UDS_SESSION_EXTENDED         3
#define UDS_SESSION_ENGINEERING      0x40

/* UDS SIDs & Negative Response Codes */
#define UDS_SID_POS_OFFSET           0x40u
#define UDS_SID_NEGATIVE_RSP         0x7Fu
#define UDS_SID_INTERNAL_TIMEOUT     0x55u  /* INFERRED: synthetic S3 expiry event */
#define UDS_NRC_SUBFUNC_NOT_SUPP     0x12u
#define UDS_NRC_CONDITIONS_NOT_CORR  0x22u
#define UDS_NRC_RESPONSE_PENDING     0x78u
#define UDS_NRC_SVC_NOT_SUPP_SESS    0x7Fu
#define UDS_SUPPRESS_POS_RSP         0xFEu
#define UDS_RSP_PENDING_TOKEN        0xFFu

/* UDS server state machine (g_uds_srv_state_3988 @ 0x3988) */
#define UDS_SRV_INIT                 0u
#define UDS_SRV_IDLE                 1u
#define UDS_SRV_EXEC                 2u
#define UDS_SRV_SEND_NRC78           3u
#define UDS_SRV_WAIT_TX              4u
#define UDS_SRV_SEND_POS_RSP         5u
#define UDS_SRV_SEND_NEG_RSP         6u
#define UDS_SRV_S3_CALLBACK          7u

/* ISO-TP (ISO 15765-2) PCI types & FlowControl statuses */
#define ISOTP_PCI_MASK               0xF0u
#define ISOTP_LOW_MASK               0x0Fu
#define ISOTP_PCI_SF                 0x00u
#define ISOTP_PCI_FF                 0x10u
#define ISOTP_PCI_CF                 0x20u
#define ISOTP_PCI_FC                 0x30u
#define ISOTP_FC_CTS                 0u
#define ISOTP_FC_WAIT                1u
#define ISOTP_MAX_FF_LEN             0x0FFFu

/* ISO-TP TX state machine (g_isotp_tx_state_3967 @ 0x3967) */
#define ISOTP_TX_INIT                0u
#define ISOTP_TX_IDLE                1u
#define ISOTP_TX_SF                  2u
#define ISOTP_TX_FF_WAIT_CONF        3u
#define ISOTP_TX_WAIT_FC             4u
#define ISOTP_TX_FC_WAIT_CONF        5u
#define ISOTP_TX_CF                  6u

/* ISO-TP secondary/RX channel state machine (g_isotp2_state_3948 @ 0x3948) */
#define ISOTP2_INIT                  0u
#define ISOTP2_IDLE                  1u
#define ISOTP2_RX_SF                 2u
#define ISOTP2_RX_FF                 3u
#define ISOTP2_RX_CF                 4u
#define ISOTP2_TX_FC_WAIT            5u

/* PDU wrapper status/result codes */
#define PDU_RES_IDLE_OK              0x0Du

/* Diagnostic / DEM constants */
#define DTC_BATCH_CHUNK              50u
#define DTC_IGN_CYCLE_CAP            1000u
#define DTC_EVT_QUEUE_CAP            5u
#define DTC_ACTIVE_FLAG_MASK         0x02u

/* ECUReset sequencer constants (g_ecu_reset_state_39BF @ 0x39BF) */
#define ECU_RESET_IDLE               0u
#define ECU_RESET_FLUSH_WAIT         1u
#define ECU_RESET_ARM_COP            2u
#define ECU_RESET_MIN_WAIT_TICKS     5u
#define ECU_RESET_MAX_WAIT_TICKS     20u
#define ECU_RESET_WAIT_CAP           21u

/* ========================================================================== */
/* Data Structures (defined in bcm_structs.h)                                 */
/* ========================================================================== */
/* uds_pdu_desc_t, isotp_frame_t, isotp_timer_ctx_t, dem_dtc_event_queue_t    */

/* ========================================================================== */
/* External RAM Globals (MMCCTL1 = 0x0F, RPAGE = 0xF9)                        */
/* ========================================================================== */

/* --- Paged RAM (0x1000..0x1FFF -> global 0x0F9000..0x0F9FFF) --- */
extern volatile uint8_t  g_veh_mode_130F;              /* 0x130F: Vehicle Mode (0=Norm, 1=Fact, 3=Transp, 5=Crash) */
extern volatile uint8_t  g_power_mode_1310;            /* 0x1310: Central Power Mode (0..9=Crank) */
extern volatile uint8_t  g_ram_1406;                   /* 0x1406: Reset/NVM interlock mask (bits 7..4) */
extern volatile uint16_t g_ram_1547;                   /* 0x1547: Shadow ignition cycle reload value */
extern volatile uint8_t  g_ram_1577;                   /* 0x1577: Post-crank enable bit (0x10) */
extern volatile uint8_t  g_ram_1578;                   /* 0x1578: Reset flush flag bit (0x08) */
extern volatile uint16_t g_ign_cycle_ctr_174C;         /* 0x174C: Ignition cycle counter (1..1000) */
extern volatile uint8_t  g_hvac_present_u0164_1D95;    /* 0x1D95: HVAC module presence / U0164 latch */
extern volatile uint8_t  g_ram_1E01;                   /* 0x1E01: HVAC / mode check byte (0x06) */
extern volatile uint16_t g_isotp2_rx_idx_1F8E;         /* 0x1F8E: Secondary ISO-TP RX index / active flag */
extern volatile int16_t  g_uds_session_1F90;           /* 0x1F90: Active UDS diagnostic session (1/2/3/0x40) */
extern volatile uint8_t  g_dtc_pass1_active_1F55;      /* 0x1F55: DTC ignition-on pass 1 active flag */

/* Four 14-byte PDU descriptors at global 0x0F9F56, 0x0F9F64, 0x0F9F72, 0x0F9F80 */
extern uds_pdu_desc_t g_pdu_can_rx_1F56;               /* 0x1F56 (GPAGE=0x0F, 0x9F56) */
extern uds_pdu_desc_t g_pdu_can_tx_1F64;               /* 0x1F64 (GPAGE=0x0F, 0x9F64) */
extern uds_pdu_desc_t g_pdu_uds_rx_1F72;               /* 0x1F72 (GPAGE=0x0F, 0x9F72) */
extern uds_pdu_desc_t g_pdu_uds_tx_1F80;               /* 0x1F80 (GPAGE=0x0F, 0x9F80) */

/* --- Fixed RAM (0x2000..0x3FFF -> global 0x0FE000..0x0FFFFF) --- */
extern volatile uint8_t  g_ram_38C0;                   /* 0x38C0: Sync-cycle trigger bitmask (bit 1) */
extern volatile uint8_t  g_ram_38F4;                   /* 0x38F4: Set to 0xFF when post-crank holdoff completes */
extern volatile uint8_t  g_dtc_cycle_marker_3910;      /* 0x3910: Set to 0xFF on ignition-on DTC cycle rollover */
extern volatile uint8_t  g_dtc_pwr_latch_3912;         /* 0x3912: Ignition-on DTC batch processing latch */
extern volatile uint8_t  g_dtc_pass2_done_3914;        /* 0x3914: DTC ignition-on pass 2 complete flag */
extern volatile uint8_t  g_com_crank_latch_3915;       /* 0x3915: Crank-detected latch for post-crank timer */
extern volatile uint8_t  g_com_postcrank_cnt_3916;     /* 0x3916: Post-crank holdoff tick counter (0..0x33) */
extern volatile uint8_t  g_com_diag_enable_3917;       /* 0x3917: Diagnostic/comms enable gate output (0/1) */
extern volatile uint8_t  g_com_prev_power_mode_3918;   /* 0x3918: Latched previous Central Power Mode */

extern isotp_timer_ctx_t g_isotp_timer_3919;           /* 0x3919..0x3929: ISO-TP link timers & flags */
extern volatile uint8_t  g_dtc_active_count_3930;      /* 0x3930: Count of enabled/active DTCs */
extern volatile uint8_t  g_dtc_evt_busy_393B;          /* 0x393B: DTC event queue item active flag */
extern volatile uint8_t  g_dtc_evt_tail_393C;          /* 0x393C: DTC event ring-buffer tail index */
extern volatile uint8_t  g_dtc_evt_head_393D;          /* 0x393D: DTC event ring-buffer head index */
extern volatile uint8_t  g_dtc_batch_done_393E;        /* 0x393E: DTC batch cycle completion flag */
extern volatile uint8_t  g_dem_enabled_393F;           /* 0x393F: DEM subsystem initialized flag */
extern volatile uint16_t g_dtc_snap_zero_3940;         /* 0x3940: Snapshot counter scratch */
extern volatile uint16_t g_dtc_snap_zero_3942;         /* 0x3942: Snapshot index scratch */
extern volatile uint16_t g_dtc_evt_cmd_3944;           /* 0x3944: Dequeued DTC event command (1..5) */
extern volatile uint16_t g_dtc_evt_arg_3946;           /* 0x3946: Dequeued DTC event argument */

extern volatile uint16_t g_isotp2_state_3948;          /* 0x3948: Secondary ISO-TP state (0..5) */
extern volatile uint8_t  g_isotp2_cf_sn_394A;          /* 0x394A: Secondary ISO-TP CF sequence number */
extern volatile uint16_t g_isotp2_rem_len_394B;        /* 0x394B: Secondary ISO-TP remaining RX bytes */
extern volatile uint32_t g_isotp2_fc_ts_394D;          /* 0x394D..0x3950: Secondary ISO-TP FC timestamp */
extern isotp_frame_t     g_isotp2_frame_3951;          /* 0x3951..0x395E: Secondary ISO-TP RX frame */

extern volatile uint16_t g_isotp_tx_state_3967;        /* 0x3967: Primary ISO-TP TX state (0..6) */
extern volatile uint16_t g_isotp_tx_len_3969;          /* 0x3969: Primary ISO-TP TX total length */
extern volatile uint16_t g_isotp_tx_off_396B;          /* 0x396B: Primary ISO-TP TX byte offset */
extern volatile uint8_t  g_isotp_tx_pending_396D;      /* 0x396D: Primary ISO-TP frame TX in-flight */
extern volatile uint8_t  g_isotp_tx_step_done_396E;    /* 0x396E: Primary ISO-TP frame ready to format */
extern volatile uint8_t  g_isotp_tx_cf_sn_396F;        /* 0x396F: Primary ISO-TP CF sequence number */
extern volatile uint16_t g_isotp_tx_rem_3970;          /* 0x3970: Primary ISO-TP remaining CF bytes */
extern isotp_frame_t     g_isotp_tx_frame_3972;        /* 0x3972..0x397F: Primary ISO-TP TX frame */

extern volatile uint8_t  g_uds_s3_notify_req_3980;     /* 0x3980: S3 callback trigger flag */
extern volatile uint8_t  g_uds_s3_expired_3981;        /* 0x3981: S3 session timeout occurred flag */
extern volatile uint16_t g_uds_s3_timer_3982;          /* 0x3982: S3 session timeout countdown */
extern volatile uint16_t g_uds_p2_elapsed_3984;        /* 0x3984: P2 / P2* elapsed ticks */
extern volatile uint16_t g_uds_nrc78_cnt_3986;         /* 0x3986: NRC 0x78 ResponsePending counter */
extern volatile uint16_t g_uds_srv_state_3988;         /* 0x3988: UDS server state (0..7) */
extern volatile uint16_t g_uds_p2_limit_398A;          /* 0x398A: Active P2 / P2* limit */
extern volatile uint16_t g_uds_svc_substate_3994;      /* 0x3994: Service execution sub-state (0..6) */
extern volatile uint16_t g_uds_svc_result_3996;        /* 0x3996: Service execution result code */
extern volatile uint16_t g_uds_neg_rsp_code_3998;      /* 0x3998: Pending NRC / response status */
extern volatile uint8_t  g_uds_flags_399A;             /* 0x399A: UDS flags (bits 7..6 response mode) */
extern volatile uint8_t  g_uds_active_rsp_mode_399C;   /* 0x399C: 0xFE=suppressed, 0xFF=normal */

extern volatile uint8_t  g_ecu_reset_req_39BD;         /* 0x39BD: ECUReset request flag */
extern volatile uint8_t  g_ecu_reset_entry_39BE;       /* 0x39BE: State-entry one-shot latch */
extern volatile uint16_t g_ecu_reset_state_39BF;       /* 0x39BF: ECUReset state (0..2) */
extern volatile uint8_t  g_ecu_reset_wait_cnt_39C0;    /* 0x39C0: Reset flush wait tick counter */
extern volatile uint8_t  g_ram_3F1F;                   /* 0x3F1F: Reset reason/status flags (bit 4) */
extern volatile uint8_t  g_ram_3F20;                   /* 0x3F20: Reset reason code (0x10) */

/* --- Remapped Internal RAM (0x4000..0x7FFF -> global 0x0FC000..0x0FFFFF) --- */
extern volatile uint8_t  g_rst_flush_4601;             /* 0x4601 */
extern volatile uint8_t  g_rst_flush_4602;             /* 0x4602 */
extern volatile uint8_t  g_rst_flush_4608;             /* 0x4608 */
extern volatile uint8_t  g_rst_flush_4609;             /* 0x4609 */
extern volatile uint8_t  g_rst_flush_464C;             /* 0x464C */
extern volatile uint8_t  g_rst_flush_464D;             /* 0x464D */
extern volatile uint8_t  g_rst_flush_4653;             /* 0x4653 */
extern volatile uint8_t  g_rst_flush_4654;             /* 0x4654 */

/* 5-slot DEM DTC event ring buffer: cmd[5] @ 0x4FE3..0x4FE7, arg[5] @ 0x4FE8..0x4FF1 */
#define g_dtc_evt_q_4FE3  BCM_RAM_PTR(dem_dtc_event_queue_t, 0x4FE3u)
extern volatile uint32_t g_uds_tick32_4FFA;            /* 0x4FFA..0x4FFD: Free-running UDS tick counter */
extern volatile uint16_t g_com_init_err_code_5771;     /* 0x5771: Latched init error code */
extern volatile uint8_t  g_com_init_err_flag_5773;     /* 0x5773: Latched init error flag */
extern volatile uint16_t g_warm_boot_sig0_7FFC;        /* 0x7FFC: Warm-reset marker 0x5555 */
extern volatile uint16_t g_warm_boot_sig1_7FFE;        /* 0x7FFE: Warm-reset marker 0xAAAA */

/* ========================================================================== */
/* Flash Configuration Constants (GPAGE = 0x7D -> PPAGE 0xF4 0x9300..0xAFFF)  */
/* ========================================================================== */

/* UDS & ISO-TP Flash Configuration (0x7D:1300..0x7D:133E, verified in FLASH_PF4_9300.bin) */
extern const uint8_t     k_isotp_pad_byte_7D_1300;     /* = 0x1A */
extern const uint8_t     k_uds_p2_def_7D_1301;         /* = 5 */
extern const uint16_t    k_uds_p2_ext_7D_1302;         /* = 250 */
extern const uint16_t    k_uds_s3_timeout_7D_1304;     /* = 500 (5000 ms @ 10 ms) */
extern const uint8_t     k_isotp_stmin_scale_7D_1306;  /* = 10 */
extern const uint16_t    k_isotp2_max_rx_7D_1307;      /* = 128 */
extern const uint16_t    k_uds_max_rsp_7D_1309;        /* = 1024 */
extern const uint8_t     k_isotp_ext_addr_7D_130F;     /* = 0 (normal addressing) */
extern const uint8_t     k_isotp_bs_7D_1310;           /* = 1 */
extern const uint8_t     k_isotp_stmin_7D_1311;        /* = 1 */
extern const uint8_t     k_isotp_fc_abort_7D_1312;     /* = 0 */
extern const uint16_t    k_isotp_n_as_7D_1313;         /* = 3 */
extern const uint16_t    k_isotp_n_bs_7D_1315;         /* = 9 */
extern const uint16_t    k_isotp_n_cr_7D_1317;         /* = 15 */
extern const cw_far_fn_t k_isotp_tx_cb_7D_131C;        /* FB:A5A1 */
extern const cw_far_fn_t k_uds_s3_cb_7D_1325;          /* FB:A630 */
extern const cw_far_fn_t k_isotp_tx_done_cb_7D_1337;   /* FB:A5E1 */

/* DEM / 246-DTC Flash Configuration (0x7D:20AF..0x7D:2345) */
extern const cw_far_fn_t k_dem_snap_cnt_cb_7D_20BE;    /* FD:AFCF */
extern const cw_far_fn_t k_dem_pre_cb_7D_20D3;         /* NULL (0:0000) */
extern const cw_far_fn_t k_dem_post_cb_7D_20D6;        /* NULL (0:0000) */
extern const cw_far_fn_t k_dem_cmd1_cb_7D_20D9;        /* NULL (0:0000) */
extern const uint16_t    k_dem_nvm_blk_size_7D_20DC;   /* = 6 */
extern const uint8_t     k_dem_nvm_rec_cnt_7D_20DE;    /* = 10 */
extern const uint16_t    k_dem_dtc_count_7D_20E3;      /* = 246 */
extern const uint8_t     k_dem_evt_q_cap_7D_20E5;      /* = 5 */
extern const uint16_t    k_dem_nvm_handle1_7D_20E8;    /* = 0 */
extern const uint16_t    k_dem_nvm_handle2_7D_20F6;    /* = 459 */
extern const uint16_t    k_dem_snap_did_tbl_7D_22E4[]; /* Snapshot DID table */
extern const uint8_t     k_dem_dtc_desc_7D_2345[];     /* 246 x 9-byte DTC descriptors (+0x00 = flags) */

/* ========================================================================== */
/* External Helper & Callee Prototypes                                        */
/* ========================================================================== */

/* D6 / F5 / EB / FB / FC / FD Middleware Helpers */
extern uint8_t  sys_core_helper_9c17(uint8_t bit_idx, volatile uint8_t *addr); /* D6:9C17 */
extern void     lib_sig_f5_fn_F5_A916(uint8_t group_id);                       /* F5:A916 */
extern uint8_t  sig_f5_fn_F5_A928(void);                                       /* F5:A928 */
extern void     hal_eb_fn_EB_8821(void);                                       /* EB:8821 */
extern void     crg_force_cop_reset(void);                                     /* EB:A812 */

extern uint16_t cfg_fb_fn_FB_8000(uint16_t off, const uds_pdu_desc_t *pdu);
extern uint8_t  cfg_fb_fn_FB_806F(uint8_t byte_val, uds_pdu_desc_t *pdu);
extern uint16_t cfg_fb_fn_FB_80D6(uint16_t len, cw_far_ptr_t dst, uint16_t src_off, const uds_pdu_desc_t *pdu);
extern uint8_t  cfg_fb_fn_FB_8246(uint16_t max_len, uds_pdu_desc_t *dst, const uds_pdu_desc_t *src);
extern void     cfg_fb_fn_FB_82E3(uds_pdu_desc_t *pdu);
extern uint8_t  cfg_fb_fn_FB_831B(uds_pdu_desc_t *pdu);
extern void     cfg_fb_fn_FB_8327(uds_pdu_desc_t *pdu);
extern void     cfg_fb_fn_FB_8335(uint16_t result, uds_pdu_desc_t *pdu);
extern uint8_t  cfg_fb_fn_FB_8344(const uds_pdu_desc_t *pdu);
extern void     cfg_fb_fn_FB_834A(uint8_t flag, uds_pdu_desc_t *pdu);
extern uint16_t get_ram3994_FB_8380(void);
extern void     set_ram3994_FB_8384(uint16_t val);
extern uint16_t get_ram3996_FB_8388(void);
extern void     set_ram3996_FB_838C(uint16_t val);
extern uint8_t  cfg_fb_sm_FB_8390(void);
extern void     pwm_drv_FB_83B3(uint16_t mode);
extern uint16_t get_ram3998_FB_83DE(void);
extern void     set_ram3998_FB_83E2(uint16_t val);
extern uint8_t  get_ram399C_FB_83E6(void);
extern void     set_ram399C_FB_83EA(uint8_t val);
extern void     set_ram399A_FB_8414(void);
extern uint16_t get_ram20E3_FB_ABD3(void);

extern void     cfg_fc_fn_FC_8000(void);
extern uint8_t  cfg_fc_tbl_FC_8892(void);
extern uint8_t  cfg_fc_fn_FC_890A(void);
extern uint8_t  cfg_fc_fn_FC_9270(void);
extern uint16_t get_ram3967_FC_9287(void);
extern void     cfg_fc_fn_FC_9AF8(uint8_t opt, cw_far_ptr_t out_ptr, uint16_t did);
extern uint8_t  cfg_fc_fn_FC_9ED3(void);
extern uint8_t  cfg_fc_fn_FC_A3DF(void);
extern uint8_t  cfg_fc_fn_FC_A553(void);
extern uint8_t  cfg_fc_sm_FC_A56E(uint8_t sid);
extern uint8_t  cfg_fc_fn_FC_AD49(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_AD4E(uint8_t val, isotp_timer_ctx_t *ctx);
extern uint8_t  cfg_fc_fn_FC_AD53(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_AD58(uint8_t val, isotp_timer_ctx_t *ctx);
extern uint16_t cfg_fc_fn_FC_AD5D(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_AD62(uint16_t val, isotp_timer_ctx_t *ctx);
extern uint32_t cfg_fc_fn_FC_AD67(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_AD70(uint32_t ts, isotp_timer_ctx_t *ctx);
extern uint32_t cfg_fc_fn_FC_AD7F(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_AD88(uint32_t ts, isotp_timer_ctx_t *ctx);
extern uint32_t cfg_fc_fn_FC_AD97(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_ADA0(uint32_t ts, isotp_timer_ctx_t *ctx);
extern uint8_t  cfg_fc_fn_FC_ADAF(const isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_ADB5(uint8_t val, isotp_timer_ctx_t *ctx);
extern void     cfg_fc_fn_FC_ADCA(uint16_t code, uint16_t sub);
extern void     cfg_fc_fn_FC_ADE9(isotp_frame_t *frame);
extern uint8_t  cfg_fc_fn_FC_AE0D(const isotp_frame_t *frame);
extern void     cfg_fc_fn_FC_AE12(isotp_frame_t *frame);
extern uint8_t  cfg_fc_fn_FC_AE19(const isotp_frame_t *frame);
extern void     cfg_fc_fn_FC_AE1E(uint8_t use_ext, isotp_frame_t *frame);
extern uint8_t  cfg_fc_fn_FC_AE3E(const isotp_frame_t *frame);
extern void     cfg_fc_fn_FC_AE43(uint8_t use_ext, isotp_frame_t *frame);
extern uint16_t cfg_fc_fn_FC_AE63(const isotp_frame_t *frame);
extern void     cfg_fc_fn_FC_AE68(uint8_t use_ext, isotp_frame_t *frame);
extern uint8_t  cfg_fc_fn_FC_AE9E(const isotp_frame_t *frame);
extern void     cfg_fc_fn_FC_AEA3(uint8_t use_ext, isotp_frame_t *frame);
extern uint8_t  cfg_fc_fn_FC_AF23(const uds_pdu_desc_t *pdu);
extern void     cfg_fc_fn_FC_AF29(uds_pdu_desc_t *pdu);
extern void     cfg_fc_fn_FC_AF40(uds_pdu_desc_t *pdu);
extern uint16_t cfg_fc_fn_FC_AF56(const uds_pdu_desc_t *pdu);
extern void     cfg_fc_fn_FC_AF5C(uint16_t val, uds_pdu_desc_t *pdu);
extern uint8_t  cfg_fc_fn_FC_AF73(const uds_pdu_desc_t *pdu);
extern void     cfg_fc_fn_FC_AF81(uint8_t byte0, uds_pdu_desc_t *pdu);
extern uint16_t cfg_fc_fn_FC_AFB9(const uds_pdu_desc_t *pdu);
extern void     cfg_fc_fn_FC_AFD7(uint16_t len, uint16_t meta, uds_pdu_desc_t *pdu);
extern uint16_t cfg_fc_fn_FC_AFF9(const uds_pdu_desc_t *pdu);

extern uint8_t  mw_fd_fn_FD_9652(void);
extern void     mw_fd_fn_FD_992D(void);
extern void     mw_fd_sm_FD_9A72(void);
extern uint16_t mw_fd_tbl_FD_A09A(uint16_t chunk_size);
extern uint16_t mw_fd_tbl_FD_A2DF(uint16_t chunk_size);
extern void     mw_fd_fn_FD_AB17(uint16_t dtc_idx);
extern uint16_t mw_fd_tbl_FD_AFE5(uint16_t dtc_idx);
extern uint8_t  mw_fd_fn_FD_B096(uint16_t dtc_idx);
extern uint16_t mw_fd_fn_FD_B141(void);
extern void     mw_fd_tbl_FD_B279(uint16_t arg, uint16_t mode);
extern void     mw_fd_sm_FD_B585(uint16_t cmd, uint16_t dtc_idx);
extern void     mw_fd_sm_FD_B736(uint16_t cmd, uint16_t dtc_idx);
extern void     mw_fd_fn_FD_BA08(uint16_t arg, uint16_t slot);
extern uint16_t mw_fd_tbl_FD_BA26(uint16_t slot);
extern uint16_t mw_fd_tbl_FD_BA99(uint16_t arg);
extern void     mw_fd_fn_FD_BD71(void);
extern uint8_t  mw_fd_tbl_FD_BEA1(uint16_t handle, uint16_t count, cw_far_ptr_t dst, uint16_t size);
extern uint8_t  mw_fd_fn_FD_BF90(void);
extern void     mw_fd_fn_FD_BFD6(void);
extern void     set_ram3967_FD_BFF9(uint16_t state);

/* 61 RX Signal Shadow Buffer Clear Helpers called by com_tick_F9_BD21 */
extern void set_ram45EE_FA_BFFA(void);
extern void set_ram45ED_F9_BE7A(void);
extern void set_ram153A_F8_824D(void);
extern void set_ram1527_F8_828D(void);
extern void set_ram153F_F8_83BE(void);
extern void set_ram1538_F8_8BF7(void);
extern void set_ram1536_F8_8C33(void);
extern void set_ram153D_F8_8D11(void);
extern void set_ram153E_F8_8D4D(void);
extern void set_ram1537_F8_8DE1(void);
extern void set_ram4627_F9_BEB4(void);
extern void set_ram460B_F9_BEEE(void);
extern void set_ram461E_F9_BF28(void);
extern void set_ram461C_F9_BF62(void);
extern void set_ram4625_F9_BF9C(void);
extern void set_ram462B_F9_BFD6(void);
extern void set_ram4629_F9_BFDA(void);
extern void set_ram462D_F9_BFDE(void);
extern void set_ram462F_F9_BFE2(void);
extern void set_ram4618_F9_BFE6(void);
extern void set_ram4615_F9_BFEA(void);
extern void set_ram4631_F9_BFEE(void);
extern void set_ram4617_F9_BFF2(void);
extern void set_ram460F_F9_BFF6(void);
extern void set_ram4613_F9_BFFA(void);
extern void set_ram4611_F8_821C(void);
extern void set_ram4608_F8_82DB(void);
extern void set_ram4609_F8_831D(void);
extern void set_ram1540_F8_8355(void);
extern void set_ram461A_F8_83FA(void);
extern void set_ram14F6_F8_8449(void);
extern void set_ram4608_F8_848E(void);
extern void set_ram45FF_F8_84D2(void);
extern void set_ram45F4_F8_851D(void);
extern void set_ram14F7_F8_856D(void);
extern void set_ram151A_F8_859A(void);
extern void set_ram1504_F8_85DB(void);
extern void set_ram460D_F8_865E(void);
extern void set_ram463C_F8_8698(void);
extern void set_ram4601_F8_871D(void);
extern void set_ram4601_F8_87AB(void);
extern void set_ram4621_F8_87EE(void);
extern void set_ram4623_F8_8828(void);
extern void set_ram45FE_F8_886B(void);
extern void set_ram45FE_F8_88D3(void);
extern void set_ram1127_F8_8961(void);
extern void set_ram45F4_F8_89EF(void);
extern void set_ram4608_F8_8A3B(void);
extern void set_ram4600_F8_8AFF(void);
extern void set_ram1525_F8_8BB8(void);
extern void set_ram45FE_F8_8B77(void);
extern void set_ram45F5_F8_8C78(void);
extern void set_ram14F0_F8_8CDA(void);
extern void set_ram154A_F8_8DA1(void);
extern void set_ram4608_F8_8623(void);
extern void set_ram45EF_F8_8E17(void);
extern void set_ram1543_F8_8E3E(void);
extern void set_ram1542_F8_8E6F(void);
extern void set_ram1524_F8_8EB3(void);
extern void set_ram1518_F8_8EE5(void);
extern void sig_f8_fn_F8_901A(void);

/* Prototypes for local functions shared across this file */
int16_t com_init_FD_9FB8(void);

/* ========================================================================== */
/* Internal Static Helpers (Deduplicated Patterns from Raw Disassembly)       */
/* ========================================================================== */

/** Invoke a 24-bit Flash callback if its far pointer is non-NULL. */
static void invoke_optional_far_cb(cw_far_fn_t cb)
{
    cw_far_ptr_t ptr = { cb.ppage, cb.addr16 };
    cw_far_ptr_t null_ptr = { 0u, 0u };
    if (cw_far_ptr_cmp(ptr, null_ptr) != 0) {
        cw_call_ind(cb);
    }
}

/** Invoke a uint8_t-returning 24-bit callback if non-NULL; returns 0 if NULL. */
static uint8_t poll_optional_far_cb(cw_far_fn_t cb)
{
    cw_far_ptr_t ptr = { cb.ppage, cb.addr16 };
    cw_far_ptr_t null_ptr = { 0u, 0u };
    if (cw_far_ptr_cmp(ptr, null_ptr) == 0) {
        return 0u;
    }
    /* Underlying assembly returns status byte in B; modeled here via cw_call_ind. */
    cw_call_ind(cb);
    return 1u;
}

/** Format an 8-byte ISO-TP payload from PDU descriptor and trigger TX callback. */
static void isotp_tx_send_frame(uint8_t start_idx, uint16_t copy_len)
{
    uint16_t i;
    for (i = start_idx; i < start_idx + copy_len; i++) {
        g_isotp_tx_frame_3972.data[i] =
            cfg_fb_fn_FB_8000(g_isotp_tx_off_396B++, &g_pdu_can_tx_1F64);
    }
    for (; i < 8u; i++) {
        g_isotp_tx_frame_3972.data[i] = 0u;
    }
    g_isotp_tx_pending_396D = 1u;
    /* Invokes k_isotp_tx_cb_7D_131C with g_isotp_tx_frame_3972.data */
    invoke_optional_far_cb(k_isotp_tx_cb_7D_131C);
    cfg_fc_fn_FC_AD70(g_uds_tick32_4FFA, &g_isotp_timer_3919);
}

/** Complete primary ISO-TP TX transfer cleanly and return to idle. */
static void isotp_tx_complete(void)
{
    cfg_fb_fn_FB_82E3(&g_pdu_can_tx_1F64);
    cfg_fb_fn_FB_8335(PDU_RES_IDLE_OK, &g_pdu_can_tx_1F64);
    g_isotp_tx_pending_396D = 0u;
    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
}

/** Reload UDS S3/P2 timers upon new RX activity or session reset. */
static void uds_reload_timers(void)
{
    g_uds_s3_timer_3982 = k_uds_s3_timeout_7D_1304;
    g_uds_p2_elapsed_3984 = 0u;
    g_uds_p2_limit_398A = k_uds_p2_def_7D_1301;
    g_uds_nrc78_cnt_3986 = 0u;
}

/** Clear pending flag on g_pdu_can_rx_1F56 if active response mode is normal (0xFF). */
static void uds_ack_can_rx_if_active(void)
{
    if ((cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 1u) &&
        (get_ram399C_FB_83E6() == UDS_RSP_PENDING_TOKEN)) {
        cfg_fc_fn_FC_AF40(&g_pdu_can_rx_1F56);
    }
}

/** Emit a 3-byte UDS Negative Response (0x7F, sid, nrc) into g_pdu_can_tx_1F64. */
static void uds_send_negative_response(uint8_t sid, uint8_t nrc)
{
    if ((g_uds_active_rsp_mode_399C == UDS_SUPPRESS_POS_RSP) ||
        (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) != 0u)) {
        return;
    }
    cfg_fc_fn_FC_AF81(UDS_SID_NEGATIVE_RSP, &g_pdu_can_tx_1F64);
    cfg_fb_fn_FB_806F(sid, &g_pdu_can_tx_1F64);
    cfg_fb_fn_FB_806F(nrc, &g_pdu_can_tx_1F64);
    cfg_fc_fn_FC_AF5C(0u, &g_pdu_can_tx_1F64);
    cfg_fc_fn_FC_AF29(&g_pdu_can_tx_1F64);
}

/* ========================================================================== */
/* 1. Middleware Initialization Routines (PPAGE 0xFD, 0xEB, 0xF9)             */
/* ========================================================================== */

/**
 * @brief Initializes all 8 comms/ISO-TP/UDS/DEM middleware sub-components
 *        and returns the logical AND of their initialization status flags.
 *
 * Original symbol: com_init_FD_9611 @ 0x7F5611 [FD:5611 / call FD:9611] (CONFIRMED)
 * Calling convention: CALL 0x9611, 0xFD -> RTC (returns uint8_t in B)
 * Caller: sched_com_init @ 0x7F53D2 [FD:93D2].
 *
 * @return Non-zero (1) if all 8 subsystems initialized cleanly; 0 on failure.
 */
uint8_t com_init_FD_9611(void)
{
    uint8_t ok = 1u;

    mw_fd_fn_FD_BFD6();
    ok &= cfg_fc_fn_FC_9270();
    ok &= cfg_fc_fn_FC_A553();
    mw_fd_fn_FD_992D();
    ok &= cfg_fc_fn_FC_A3DF();
    ok &= com_init_FD_9FB8();
    ok &= cfg_fc_fn_FC_9ED3();
    ok &= mw_fd_fn_FD_9652();

    return ok;
}

/**
 * @brief Latches a middleware initialization error code and status flag.
 *
 * Original symbol: com_init_EB_A878 @ 0x7AE878 [EB:A878] (CONFIRMED)
 * Calling convention: B = status_flag, [SP+4] = error_code -> CALL 0xA878, 0xEB -> RTC
 * Caller: sched_com_init (0x2A30 on FD:9611 failure, 0x2A31 on FD:9FB8 failure).
 *
 * @param status_flag Failure indicator byte (1 from sched_com_init).
 * @param code        16-bit diagnostic init error code (0x2A30 / 0x2A31).
 * @return Always 0.
 */
uint8_t com_init_EB_A878(uint8_t status_flag, uint16_t code)
{
    g_com_init_err_code_5771 = code;
    g_com_init_err_flag_5773 = status_flag;
    return 0u;
}

/**
 * @brief Initializes the Diagnostic Event Manager (DEM / 246-DTC engine),
 *        verifies NVM DTC storage blocks, and counts active DTC descriptors.
 *
 * Original symbol: com_init_FD_9FB8 @ 0x7F5FB8 [FD:5FB8 / call FD:9FB8] (CONFIRMED)
 * Calling convention: CALL 0x9FB8, 0xFD -> RTC (returns int16_t in D: 1=OK, 0=err)
 * Callers: sched_com_init @ FD:93D2, com_init_FD_9611 @ FD:9611.
 *
 * @return 1 on success, 0 if NVM load or validation failed.
 */
int16_t com_init_FD_9FB8(void)
{
    int16_t  ret = 1;
    uint8_t  nvm_buf[4];
    uint16_t dtc_idx;
    uint8_t  ok1;
    uint8_t  ok2;

    g_dtc_batch_done_393E = 0u;
    g_dem_enabled_393F = 1u;
    g_dtc_evt_tail_393C = 0u;
    g_dtc_evt_head_393D = 0u;

    /* Load primary DTC NVM status block */
    ok1 = mw_fd_tbl_FD_BEA1(k_dem_nvm_handle1_7D_20E8, 1u,
                            cw_logical_to_global((uintptr_t)nvm_buf),
                            k_dem_nvm_blk_size_7D_20DC);
    if ((ok1 == 0u) && (mw_fd_fn_FD_B141() == 9u)) {
        ret = 0;
    }

    mw_fd_fn_FD_BD71();

    /* Load secondary DTC NVM mirror block into paged RAM 0x0FD002 (30 bytes) */
    {
        cw_far_ptr_t sec_dst = { 0x0Fu, 0xD002u };
        ok2 = mw_fd_tbl_FD_BEA1(k_dem_nvm_handle2_7D_20F6,
                                k_dem_nvm_rec_cnt_7D_20DE * 3u,
                                sec_dst,
                                k_dem_nvm_blk_size_7D_20DC);
        if (ok2 == 0u) {
            ret = 0;
        }
    }

    if (mw_fd_fn_FD_BF90() == 0u) {
        cfg_fc_fn_FC_ADCA(2u, 8u);
        ret = 0;
    }

    /* Count enabled/active DTCs across all 246 descriptors in 0x7D:2345 */
    g_dtc_active_count_3930 = 0u;
    for (dtc_idx = 0u; dtc_idx < k_dem_dtc_count_7D_20E3; dtc_idx++) {
        if (mw_fd_fn_FD_B096(dtc_idx) == 1u) {
            uint8_t desc_flags = k_dem_dtc_desc_7D_2345[dtc_idx * 9u];
            if ((desc_flags & DTC_ACTIVE_FLAG_MASK) != 0u) {
                g_dtc_active_count_3930++;
            }
        }
    }

    cfg_fc_fn_FC_8000();
    return ret;
}

/**
 * @brief Runs full-pass DTC status / aging initialization via FD:A09A(0xFFFF).
 *
 * Original symbol: com_init_FD_A092 @ 0x7F6092 [FD:6092 / call FD:A092] (CONFIRMED)
 * Calling convention: CALL 0xA092, 0xFD -> RTC
 * Caller: sched_com_init @ FD:93D2.
 */
void com_init_FD_A092(void)
{
    mw_fd_tbl_FD_A09A(0xFFFFu);
}

/**
 * @brief Enforces the crank-inhibit and 51-tick (~510 ms) post-crank holdoff
 *        gate for diagnostic/comms availability (g_com_diag_enable_3917).
 *
 * Original symbol: com_init_FD_959C @ 0x7F559C [FD:559C / call FD:959C] (CONFIRMED)
 * Calling convention: CALL 0x959C, 0xFD -> RTC
 * Callers: sched_com_init @ FD:93D2, sched_com_tick @ FD:9417.
 */
void com_init_FD_959C(void)
{
    bool postcrank_ready = true;

    if (g_power_mode_1310 == POWER_MODE_CRANK) {
        g_com_postcrank_cnt_3916 = 0u;
        g_com_crank_latch_3915 = 1u;
    } else if (g_com_crank_latch_3915 == 1u) {
        if (g_com_postcrank_cnt_3916 < POSTCRANK_HOLDOFF_TICKS) {
            g_com_postcrank_cnt_3916++;
        }
        if (g_com_postcrank_cnt_3916 < POSTCRANK_HOLDOFF_TICKS) {
            postcrank_ready = false;
        } else {
            g_com_crank_latch_3915 = 0u;
            g_ram_1577 |= 0x10u;
            g_ram_38F4 = 0xFFu;
            postcrank_ready = true;
        }
    }

    if ((g_veh_mode_130F != VEH_MODE_FACTORY_1) &&
        (g_veh_mode_130F != VEH_MODE_TRANSPORT) &&
        (g_power_mode_1310 != POWER_MODE_CRANK) &&
        postcrank_ready &&
        (g_dtc_pwr_latch_3912 == 0u)) {
        g_com_diag_enable_3917 = 1u;
    } else {
        g_com_diag_enable_3917 = 0u;
    }
}

/**
 * @brief Clears HVAC U0164 presence flag (0x1D95) and triggers signal group 15
 *        when the startup/mode condition (0x1D95 == 0x11 && 0x1E01 == 0x06) holds.
 *
 * Original symbol: com_init_F9_AAC9 @ 0x7E6AC9 [F9:AAC9] (CONFIRMED)
 * Calling convention: CALL 0xAAC9, 0xF9 -> RTC
 * Caller: sched_com_init @ FD:93D2.
 */
void com_init_F9_AAC9(void)
{
    if ((g_hvac_present_u0164_1D95 == 0x11u) && (g_ram_1E01 == 0x06u)) {
        g_hvac_present_u0164_1D95 = 0u;
        lib_sig_f5_fn_F5_A916(0x0Fu);
    }
}

/* ========================================================================== */
/* 2. ISO-TP, UDS, DEM & Reset Tick Handlers (PPAGE 0xFC, 0xF9, 0xFD, 0xFB)   */
/* ========================================================================== */

/**
 * @brief Primary ISO-TP (ISO 15765-2) TX confirmation & FlowControl wait state
 *        machine (states 0..6 in g_isotp_tx_state_3967).
 *
 * Original symbol: com_tick_FC_928B @ 0x7F128B [FC:928B] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0x928B, 0xFC -> RTC (binary returns u16 1=idle, 0=busy)
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FC_928B(void)
{
    uint32_t elapsed;

    g_isotp_tx_step_done_396E = 0u;

    switch (g_isotp_tx_state_3967) {
    case ISOTP_TX_INIT:
        cfg_fc_fn_FC_9270();
        g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
        break;

    case ISOTP_TX_IDLE:
        if (g_isotp_tx_pending_396D == 1u) {
            elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD67(&g_isotp_timer_3919);
            if (elapsed > (uint32_t)k_isotp_n_as_7D_1313) {
                cfg_fb_fn_FB_8335(0u, &g_pdu_can_tx_1F64);
                g_isotp_tx_pending_396D = 0u;
                g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
            } else {
                uint8_t cb_res = poll_optional_far_cb(k_isotp_tx_done_cb_7D_1337);
                if (cb_res == 1u) {
                    cfg_fb_fn_FB_82E3(&g_pdu_can_tx_1F64);
                    cfg_fb_fn_FB_8335(PDU_RES_IDLE_OK, &g_pdu_can_tx_1F64);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                } else {
                    cfg_fb_fn_FB_82E3(&g_pdu_can_tx_1F64);
                    cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_tx_1F64);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                }
            }
        }
        break;

    case ISOTP_TX_FF_WAIT_CONF:
        if (g_isotp_tx_pending_396D == 1u) {
            elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD67(&g_isotp_timer_3919);
            if (elapsed > (uint32_t)k_isotp_n_as_7D_1313) {
                cfg_fb_fn_FB_8335(0u, &g_pdu_can_tx_1F64);
                g_isotp_tx_pending_396D = 0u;
                g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
            } else {
                uint8_t cb_res = poll_optional_far_cb(k_isotp_tx_done_cb_7D_1337);
                if (cb_res == 1u) {
                    cfg_fc_fn_FC_AD88(g_uds_tick32_4FFA, &g_isotp_timer_3919);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_WAIT_FC;
                } else {
                    cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_tx_1F64);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                }
            }
        }
        break;

    case ISOTP_TX_WAIT_FC:
        elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD7F(&g_isotp_timer_3919);
        if ((cfg_fc_fn_FC_AD49(&g_isotp_timer_3919) == 1u) &&
            (elapsed > (uint32_t)k_isotp_n_bs_7D_1315)) {
            g_isotp_tx_state_3967 = ISOTP_TX_FC_WAIT_CONF;
        } else if ((cfg_fc_fn_FC_AD49(&g_isotp_timer_3919) == 1u) &&
                   (elapsed <= (uint32_t)k_isotp_n_bs_7D_1315)) {
            cfg_fc_fn_FC_AF40(&g_pdu_can_tx_1F64);
            cfg_fb_fn_FB_8335(1u, &g_pdu_can_tx_1F64);
            cfg_fc_fn_FC_AD4E(0u, &g_isotp_timer_3919);
            g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
        } else if (cfg_fc_fn_FC_AD49(&g_isotp_timer_3919) == 0u) {
            g_isotp_tx_state_3967 = ISOTP_TX_CF;
            g_isotp_tx_step_done_396E = 1u;
        }
        break;

    case ISOTP_TX_FC_WAIT_CONF:
        if (g_isotp_tx_pending_396D == 1u) {
            elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD67(&g_isotp_timer_3919);
            if (elapsed > (uint32_t)k_isotp_n_as_7D_1313) {
                cfg_fb_fn_FB_8335(0u, &g_pdu_can_tx_1F64);
                g_isotp_tx_pending_396D = 0u;
                g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
            } else {
                uint8_t cb_res = poll_optional_far_cb(k_isotp_tx_done_cb_7D_1337);
                if (cb_res == 1u) {
                    cfg_fc_fn_FC_AD58(0u, &g_isotp_timer_3919);
                    cfg_fc_fn_FC_ADA0(g_uds_tick32_4FFA, &g_isotp_timer_3919);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                } else {
                    cfg_fc_fn_FC_AD58(0u, &g_isotp_timer_3919);
                    cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_tx_1F64);
                    g_isotp_tx_pending_396D = 0u;
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                }
            }
        }
        break;

    case ISOTP_TX_CF:
        if (g_isotp_tx_pending_396D == 1u) {
            elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD67(&g_isotp_timer_3919);
            if (elapsed > (uint32_t)k_isotp_n_as_7D_1313) {
                cfg_fb_fn_FB_82E3(&g_pdu_can_tx_1F64);
                cfg_fb_fn_FB_8335(0u, &g_pdu_can_tx_1F64);
                g_isotp_tx_pending_396D = 0u;
                g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
            } else {
                uint8_t cb_res = poll_optional_far_cb(k_isotp_tx_done_cb_7D_1337);
                if (cb_res == 1u) {
                    if (g_isotp_tx_off_396B >= g_isotp_tx_len_3969) {
                        isotp_tx_complete();
                    } else {
                        g_isotp_tx_state_3967 = ISOTP_TX_CF;
                        g_isotp_tx_step_done_396E = 1u;
                    }
                    g_isotp_tx_pending_396D = 0u;
                } else {
                    cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_tx_1F64);
                    g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
                }
            }
        }
        break;

    default:
        cfg_fc_fn_FC_9270();
        break;
    }

    if ((g_isotp_tx_state_3967 == ISOTP_TX_INIT) || (g_isotp_tx_state_3967 == ISOTP_TX_IDLE)) {
        cfg_fc_fn_FC_ADB5(0u, &g_isotp_timer_3919);
    } else {
        cfg_fc_fn_FC_ADB5(1u, &g_isotp_timer_3919);
    }
}

/**
 * @brief Secondary ISO-TP (ISO 15765-2) RX/FC state machine
 *        (g_isotp2_state_3948 states 0..5, using CAN RX buffer 0x1F56 and frame 0x3951).
 *
 * Original symbol: com_tick_FC_894B @ 0x7F094B [FC:894B] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0x894B, 0xFC -> RTC (binary returns u16 1=idle, 0=busy)
 * Caller: sched_com_tick @ FD:9417 (gated by g_com_cycle_started_1F54 == 1).
 */
void com_tick_FC_894B(void)
{
    uint8_t  skip_rx_dispatch = 0u;
    uint8_t  use_ext = (g_isotp2_rx_idx_1F8E == 0u) ? 1u : 0u;
    uint8_t  pci_type;
    uint16_t tx_state;

    switch (g_isotp2_state_3948) {
    case ISOTP2_INIT:
        mw_fd_fn_FD_BFD6();
        g_isotp2_state_3948 = ISOTP2_IDLE;
        break;

    case ISOTP2_IDLE:
        if ((cfg_fc_tbl_FC_8892() == 1u) && (cfg_fc_fn_FC_890A() == 1u)) {
            cfg_fc_fn_FC_AE1E(use_ext, &g_isotp2_frame_3951);
            pci_type = cfg_fc_fn_FC_AE19(&g_isotp2_frame_3951);
            tx_state = get_ram3967_FC_9287();

            if (pci_type == ISOTP_PCI_SF) {
                if ((tx_state != ISOTP_TX_WAIT_FC) && (tx_state != ISOTP_TX_CF)) {
                    g_isotp2_state_3948 = ISOTP2_RX_SF;
                    set_ram3967_FD_BFF9(1u);
                }
            } else if (pci_type == ISOTP_PCI_FF) {
                if ((tx_state != ISOTP_TX_WAIT_FC) && (tx_state != ISOTP_TX_CF) &&
                    (g_isotp2_rx_idx_1F8E == 0u)) {
                    g_isotp2_state_3948 = ISOTP2_RX_FF;
                    set_ram3967_FD_BFF9(1u);
                } else {
                    cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                    g_isotp2_state_3948 = ISOTP2_IDLE;
                }
            } else if (pci_type == ISOTP_PCI_FC) {
                if (g_isotp2_rx_idx_1F8E == 0u) {
                    uint8_t fs = g_isotp2_frame_3951.data[0] & ISOTP_LOW_MASK;
                    if (fs == ISOTP_FC_CTS) {
                        cfg_fc_fn_FC_AD4E(0u, &g_isotp_timer_3919);
                    } else if (fs == ISOTP_FC_WAIT) {
                        cfg_fc_fn_FC_AD88(g_uds_tick32_4FFA, &g_isotp_timer_3919);
                    } else {
                        cfg_fb_fn_FB_8335(9u, &g_pdu_can_rx_1F56);
                    }
                }
                cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                g_isotp2_state_3948 = ISOTP2_IDLE;
            } else if (k_isotp_fc_abort_7D_1312 == 1u) {
                cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
            }
        }
        break;

    case ISOTP2_RX_CF: {
        uint32_t elapsed = g_uds_tick32_4FFA - cfg_fc_fn_FC_AD97(&g_isotp_timer_3919);
        if (cfg_fc_tbl_FC_8892() == 1u) {
            if (cfg_fc_fn_FC_890A() == 1u) {
                cfg_fc_fn_FC_AE1E(use_ext, &g_isotp2_frame_3951);
                pci_type = cfg_fc_fn_FC_AE19(&g_isotp2_frame_3951);
                if (pci_type == ISOTP_PCI_CF) {
                    if (g_isotp2_rx_idx_1F8E == 0u) {
                        /* Proceed directly to RX_CF payload handler below */
                        break;
                    }
                } else if (pci_type == ISOTP_PCI_SF) {
                    cfg_fc_fn_FC_ADAF(&g_isotp_timer_3919);
                    if ((k_isotp_fc_abort_7D_1312 != 0u) || (g_isotp2_rx_idx_1F8E == 1u)) {
                        cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                        cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
                        g_isotp2_state_3948 = ISOTP2_RX_SF;
                        skip_rx_dispatch = 1u;
                    } else {
                        g_isotp2_state_3948 = ISOTP2_TX_FC_WAIT;
                    }
                } else if (pci_type == ISOTP_PCI_FF) {
                    if (g_isotp2_rx_idx_1F8E == 0u) {
                        cfg_fc_fn_FC_ADAF(&g_isotp_timer_3919);
                        if (k_isotp_fc_abort_7D_1312 != 0u) {
                            cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                            cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
                            g_isotp2_state_3948 = ISOTP2_RX_FF;
                        } else {
                            g_isotp2_state_3948 = ISOTP2_TX_FC_WAIT;
                        }
                    }
                } else if (k_isotp_fc_abort_7D_1312 == 1u) {
                    cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
                }
            }
        } else if (elapsed >= (uint32_t)k_isotp_n_cr_7D_1317) {
            cfg_fb_fn_FB_8335(2u, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
        }
        break;
    }

    case ISOTP2_TX_FC_WAIT: {
        uint32_t elapsed = g_uds_tick32_4FFA - g_isotp2_fc_ts_394D;
        uint32_t wait_lim = k_isotp_n_as_7D_1313 + k_isotp_n_bs_7D_1315;
        if ((cfg_fc_fn_FC_AD53(&g_isotp_timer_3919) == 1u) && (elapsed > wait_lim)) {
            g_isotp2_state_3948 = ISOTP2_TX_FC_WAIT;
        } else if ((cfg_fc_fn_FC_AD53(&g_isotp_timer_3919) == 1u) && (elapsed <= wait_lim)) {
            cfg_fb_fn_FB_8335(4u, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
        } else if (cfg_fc_fn_FC_AD53(&g_isotp_timer_3919) == 0u) {
            g_isotp2_state_3948 = ISOTP2_RX_CF;
        }
        /* Poll concurrent incoming frame while waiting for FC */
        if ((cfg_fc_tbl_FC_8892() == 1u) && (cfg_fc_fn_FC_890A() == 1u)) {
            cfg_fc_fn_FC_AE1E(use_ext, &g_isotp2_frame_3951);
            pci_type = cfg_fc_fn_FC_AE19(&g_isotp2_frame_3951);
            if (pci_type == ISOTP_PCI_SF) {
                cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
                g_isotp2_state_3948 = ISOTP2_RX_SF;
                skip_rx_dispatch = 1u;
            } else if ((pci_type == ISOTP_PCI_FF) && (g_isotp2_rx_idx_1F8E == 0u)) {
                cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                cfg_fb_fn_FB_8335(0x0Au, &g_pdu_can_rx_1F56);
                g_isotp2_state_3948 = ISOTP2_RX_FF;
                skip_rx_dispatch = 1u;
            }
        }
        break;
    }

    default:
        mw_fd_fn_FD_BFD6();
        break;
    }

    if (skip_rx_dispatch != 0u) {
        return;
    }

    /* Second switch: active RX payload assembly for states 2 (SF), 3 (FF), 4 (CF) */
    switch (g_isotp2_state_3948) {
    case ISOTP2_RX_SF: {
        uint16_t sf_len;
        uint16_t copied;
        cw_far_ptr_t src_ptr = { 0x0Fu, 0xB952u };

        cfg_fc_fn_FC_AE43(use_ext, &g_isotp2_frame_3951);
        sf_len = cfg_fc_fn_FC_AE3E(&g_isotp2_frame_3951);
        if ((sf_len == 0u) ||
            ((g_isotp2_rx_idx_1F8E == 0u) && (k_isotp_ext_addr_7D_130F == 1u) && (sf_len >= 7u)) ||
            ((g_isotp2_rx_idx_1F8E == 1u) && (k_isotp_ext_addr_7D_130F == 1u) && (sf_len >= 8u)) ||
            ((k_isotp_ext_addr_7D_130F == 0u) && (sf_len >= 8u))) {
            cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
            break;
        }
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 0u) {
            cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
            if ((g_isotp2_rx_idx_1F8E == 0u) && (g_isotp2_frame_3951.data[1] == 0x3Eu)) {
                if (cfg_fb_fn_FB_8344(&g_pdu_can_rx_1F56) != 0u) {
                    cfg_fb_fn_FB_8335(3u, &g_pdu_can_rx_1F56);
                    g_isotp2_state_3948 = ISOTP2_IDLE;
                    break;
                }
                cfg_fb_fn_FB_834A(1u, &g_pdu_can_rx_1F56);
            }
            cfg_fc_fn_FC_AF5C(g_isotp2_rx_idx_1F8E, &g_pdu_can_rx_1F56);
            if ((k_isotp_ext_addr_7D_130F == 1u) && (g_isotp2_rx_idx_1F8E == 0u)) {
                src_ptr.addr = 0xB953u; /* g_isotp2_frame_3951.data[2] */
            }
            copied = cfg_fb_fn_FB_80D6(sf_len, src_ptr, 0u, &g_pdu_can_rx_1F56);
            if (copied == sf_len) {
                cfg_fb_fn_FB_8327(&g_pdu_can_rx_1F56);
            } else {
                cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_rx_1F56);
            }
        }
        g_isotp2_state_3948 = ISOTP2_IDLE;
        break;
    }

    case ISOTP2_RX_FF: {
        uint16_t ff_len;
        uint16_t chunk;
        uint16_t copied;
        cw_far_ptr_t src_ptr = { 0x0Fu, 0xB953u };

        cfg_fc_fn_FC_AE68(use_ext, &g_isotp2_frame_3951);
        ff_len = cfg_fc_fn_FC_AE63(&g_isotp2_frame_3951);
        if ((ff_len <= 6u) || (ff_len > k_isotp2_max_rx_7D_1307)) {
            cfg_fc_fn_FC_AD58(1u, &g_isotp_timer_3919);
            cfg_fc_fn_FC_AD62(2u, &g_isotp_timer_3919);
            cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
            break;
        }
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 0u) {
            cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
            if ((k_isotp_ext_addr_7D_130F == 1u) && (g_isotp2_rx_idx_1F8E == 0u)) {
                src_ptr.addr = 0xB954u;
                chunk = 5u;
            } else {
                chunk = 6u;
            }
            copied = cfg_fb_fn_FB_80D6(chunk, src_ptr, 0u, &g_pdu_can_rx_1F56);
            if (copied != chunk) {
                cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
                cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_rx_1F56);
            }
            g_isotp2_rem_len_394B = ff_len - chunk;
            if (cfg_fc_fn_FC_AFF9(&g_pdu_can_rx_1F56) == PDU_RES_IDLE_OK) {
                cfg_fc_fn_FC_AFD7(ff_len, g_isotp2_rx_idx_1F8E, &g_pdu_can_rx_1F56);
            }
            g_isotp2_cf_sn_394A = 0u;
            cfg_fc_fn_FC_AD58(1u, &g_isotp_timer_3919);
            g_isotp2_fc_ts_394D = g_uds_tick32_4FFA;
            cfg_fc_fn_FC_AD62(0u, &g_isotp_timer_3919);
            g_isotp2_state_3948 = ISOTP2_TX_FC_WAIT;
        }
        break;
    }

    case ISOTP2_RX_CF: {
        uint16_t chunk;
        uint16_t copied;
        cw_far_ptr_t src_ptr = { 0x0Fu, 0xB952u };

        cfg_fc_fn_FC_ADA0(g_uds_tick32_4FFA, &g_isotp_timer_3919);
        g_isotp2_cf_sn_394A = (g_isotp2_cf_sn_394A + 1u) & ISOTP_LOW_MASK;
        cfg_fc_fn_FC_AEA3(use_ext, &g_isotp2_frame_3951);
        if (cfg_fc_fn_FC_AE9E(&g_isotp2_frame_3951) != g_isotp2_cf_sn_394A) {
            cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
            cfg_fb_fn_FB_8335(7u, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
            break;
        }
        if ((k_isotp_ext_addr_7D_130F == 1u) && (g_isotp2_rx_idx_1F8E == 0u)) {
            src_ptr.addr = 0xB953u;
            chunk = (g_isotp2_rem_len_394B <= 6u) ? g_isotp2_rem_len_394B : 6u;
        } else {
            chunk = (g_isotp2_rem_len_394B <= 7u) ? g_isotp2_rem_len_394B : 7u;
        }
        copied = cfg_fb_fn_FB_80D6(chunk, src_ptr,
                                   cfg_fc_fn_FC_AFB9(&g_pdu_can_rx_1F56) - g_isotp2_rem_len_394B,
                                   &g_pdu_can_rx_1F56);
        if (copied != chunk) {
            cfg_fb_fn_FB_82E3(&g_pdu_can_rx_1F56);
            cfg_fb_fn_FB_8335(0x0Cu, &g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
            break;
        }
        if (g_isotp2_rem_len_394B <= chunk) {
            cfg_fb_fn_FB_8327(&g_pdu_can_rx_1F56);
            g_isotp2_state_3948 = ISOTP2_IDLE;
        } else {
            if ((k_isotp_bs_7D_1310 != 0u) && ((g_isotp2_cf_sn_394A % k_isotp_bs_7D_1310) == 0u)) {
                cfg_fc_fn_FC_AD58(1u, &g_isotp_timer_3919);
                cfg_fc_fn_FC_AD62(0u, &g_isotp_timer_3919);
                g_isotp2_fc_ts_394D = g_uds_tick32_4FFA;
                g_isotp2_state_3948 = ISOTP2_TX_FC_WAIT;
            }
            g_isotp2_rem_len_394B = g_isotp2_rem_len_394B - chunk;
        }
        break;
    }

    default:
        break;
    }
}

/**
 * @brief UDS (ISO 14229) Server State Machine, S3 Session Timeout Supervisor,
 *        P2/P2* ResponsePending (NRC 0x78) Timer, and Service Dispatcher.
 *
 * Original symbol: com_tick_FC_A591 @ 0x7F2591 [FC:A591] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0xA591, 0xFC -> RTC
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FC_A591(void)
{
    g_uds_tick32_4FFA++;

    /* 1. Monitor CAN RX/TX PDUs and decrement S3 session timer when idle */
    if (cfg_fb_fn_FB_831B(&g_pdu_can_rx_1F56) == 1u) {
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 1u) {
            g_uds_s3_timer_3982 = k_uds_s3_timeout_7D_1304;
            if (cfg_fc_fn_FC_AFF9(&g_pdu_can_rx_1F56) != PDU_RES_IDLE_OK) {
                cfg_fb_fn_FB_8335(PDU_RES_IDLE_OK, &g_pdu_can_rx_1F56);
                cfg_fc_fn_FC_AF40(&g_pdu_can_rx_1F56);
            }
        } else if (cfg_fb_fn_FB_8344(&g_pdu_can_rx_1F56) == 1u) {
            g_uds_s3_timer_3982 = k_uds_s3_timeout_7D_1304;
            cfg_fb_fn_FB_834A(0u, &g_pdu_can_rx_1F56);
        } else if ((cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u) &&
                   (cfg_fc_fn_FC_AF23(&g_pdu_uds_rx_1F72) == 0u) &&
                   (cfg_fc_fn_FC_AF23(&g_pdu_uds_tx_1F80) == 0u)) {
            if (g_uds_s3_timer_3982 > 0u) {
                g_uds_s3_timer_3982--;
            }
            if (g_uds_s3_timer_3982 == 0u) {
                if ((g_uds_session_1F90 == UDS_SESSION_EXTENDED) ||
                    (g_uds_session_1F90 == UDS_SESSION_ENGINEERING)) {
                    g_uds_session_1F90 = UDS_SESSION_DEFAULT;
                    g_uds_s3_expired_3981 = 1u;
                }
                g_uds_s3_timer_3982 = k_uds_s3_timeout_7D_1304;
            }
        }
    } else {
        g_uds_s3_timer_3982 = k_uds_s3_timeout_7D_1304;
    }

    /* 2. First switch: handle pending TX completion / NRC 0x78 / S3 abort */
    switch (g_uds_srv_state_3988) {
    case UDS_SRV_EXEC:
    case UDS_SRV_SEND_NRC78: {
        uint16_t sub = get_ram3994_FB_8380();
        if ((sub >= 1u) && (sub <= 4u)) {
            if (sub == 1u) {
                g_uds_nrc78_cnt_3986++;
            }
            if ((g_uds_s3_expired_3981 == 1u) || (g_uds_s3_notify_req_3980 == 1u)) {
                set_ram399A_FB_8414();
            }
        }
        if ((g_uds_srv_state_3988 == UDS_SRV_SEND_NRC78) &&
            (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u)) {
            g_uds_srv_state_3988 = UDS_SRV_EXEC;
        }
        break;
    }

    case UDS_SRV_SEND_POS_RSP:
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u) {
            uint16_t sub = get_ram3994_FB_8380();
            if (sub == 4u) {
                set_ram3994_FB_8384(3u);
                g_uds_srv_state_3988 = UDS_SRV_EXEC;
            } else if (sub == 5u) {
                set_ram3994_FB_8384(0u);
                g_uds_srv_state_3988 = UDS_SRV_IDLE;
            }
        } else {
            uds_ack_can_rx_if_active();
        }
        break;

    case UDS_SRV_SEND_NEG_RSP:
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u) {
            g_uds_srv_state_3988 = UDS_SRV_IDLE;
        }
        break;

    default:
        break;
    }

    /* 3. Second switch: main UDS request intake & service execution */
    switch (g_uds_srv_state_3988) {
    case UDS_SRV_INIT:
        cfg_fc_fn_FC_A553();
        break;

    case UDS_SRV_IDLE:
        if ((g_uds_s3_notify_req_3980 == 1u) &&
            (g_uds_s3_timer_3982 == 0u) &&
            (g_uds_s3_expired_3981 == 0u)) {
            g_uds_srv_state_3988 = UDS_SRV_S3_CALLBACK;
        } else if (cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 1u) {
            uint8_t sid = cfg_fc_fn_FC_AF73(&g_pdu_can_rx_1F56);
            bool sid_allowed = false;

            if (g_uds_session_1F90 == UDS_SESSION_DEFAULT) {
                sid_allowed = (cfg_fc_sm_FC_A56E(sid) == 1u);
            } else if ((g_uds_session_1F90 == UDS_SESSION_EXTENDED) ||
                       (g_uds_session_1F90 == UDS_SESSION_ENGINEERING)) {
                sid_allowed = true;
            }

            if (sid_allowed) {
                uds_reload_timers();
                cfg_fb_fn_FB_8246(k_uds_max_rsp_7D_1309, &g_pdu_uds_rx_1F72, &g_pdu_can_rx_1F56);
                set_ram399C_FB_83EA(UDS_RSP_PENDING_TOKEN);
                set_ram3996_FB_838C(0u);
                pwm_drv_FB_83B3(0u);
                set_ram3994_FB_8384(1u);
                cfg_fc_fn_FC_AF40(&g_pdu_can_rx_1F56);
                cfg_fc_fn_FC_AF29(&g_pdu_uds_rx_1F72);
                g_uds_srv_state_3988 = UDS_SRV_EXEC;
            } else {
                if (cfg_fc_fn_FC_AF56(&g_pdu_can_rx_1F56) == 0u) {
                    set_ram399C_FB_83EA(UDS_RSP_PENDING_TOKEN);
                    set_ram3998_FB_83E2(UDS_NRC_SVC_NOT_SUPP_SESS);
                    cfg_fc_fn_FC_AF81(sid, &g_pdu_uds_rx_1F72);
                    g_uds_srv_state_3988 = UDS_SRV_SEND_NEG_RSP;
                }
                cfg_fc_fn_FC_AF40(&g_pdu_can_rx_1F56);
            }
        } else if (g_uds_s3_expired_3981 == 1u) {
            uds_reload_timers();
            cfg_fb_fn_FB_82E3(&g_pdu_uds_rx_1F72);
            cfg_fc_fn_FC_AF5C(0u, &g_pdu_uds_rx_1F72);
            cfg_fc_fn_FC_AF81(UDS_SID_INTERNAL_TIMEOUT, &g_pdu_uds_rx_1F72);
            set_ram399C_FB_83EA(UDS_SUPPRESS_POS_RSP);
            set_ram3996_FB_838C(0u);
            pwm_drv_FB_83B3(0u);
            set_ram3994_FB_8384(1u);
            cfg_fc_fn_FC_AF29(&g_pdu_uds_rx_1F72);
            g_uds_s3_expired_3981 = 0u;
            g_uds_srv_state_3988 = UDS_SRV_EXEC;
        }
        break;

    case UDS_SRV_S3_CALLBACK:
        invoke_optional_far_cb(k_uds_s3_cb_7D_1325);
        g_uds_srv_state_3988 = UDS_SRV_IDLE;
        break;

    default:
        break;
    }

    /* Execute active UDS service state machine if in UDS_SRV_EXEC */
    if (g_uds_srv_state_3988 == UDS_SRV_EXEC) {
        uint16_t sub;
        mw_fd_sm_FD_9A72();
        g_uds_p2_elapsed_3984++;
        sub = get_ram3994_FB_8380();

        switch (sub) {
        case 0u:
            cfg_fc_fn_FC_A553();
            break;

        case 1u:
            uds_ack_can_rx_if_active();
            if ((g_uds_p2_elapsed_3984 >= g_uds_p2_limit_398A) &&
                (get_ram399C_FB_83E6() != UDS_SUPPRESS_POS_RSP)) {
                g_uds_srv_state_3988 = UDS_SRV_SEND_NRC78;
            }
            break;

        case 2u:
        case 3u:
            if ((cfg_fc_fn_FC_AF23(&g_pdu_can_rx_1F56) == 1u) &&
                (get_ram399C_FB_83E6() == UDS_RSP_PENDING_TOKEN)) {
                cfg_fc_fn_FC_AF40(&g_pdu_can_rx_1F56);
            }
            break;

        case 4u:
            uds_ack_can_rx_if_active();
            switch (get_ram3996_FB_8388()) {
            case 0u:
                if (g_uds_p2_elapsed_3984 >= g_uds_p2_limit_398A) {
                    g_uds_srv_state_3988 = UDS_SRV_SEND_NRC78;
                }
                break;
            case 1u:
                g_uds_srv_state_3988 = UDS_SRV_SEND_POS_RSP;
                break;
            case 2u:
            case 9u:
                cfg_fc_fn_FC_AF40(&g_pdu_uds_tx_1F80);
                cfg_fb_fn_FB_82E3(&g_pdu_uds_tx_1F80);
                g_uds_srv_state_3988 = UDS_SRV_IDLE;
                break;
            case 3u: {
                uint8_t rsp_mode = cfg_fb_sm_FB_8390();
                if (rsp_mode == 0u) {
                    g_uds_srv_state_3988 = UDS_SRV_SEND_POS_RSP;
                } else if (rsp_mode == 1u) {
                    set_ram3998_FB_83E2(UDS_NRC_CONDITIONS_NOT_CORR);
                    g_uds_srv_state_3988 = UDS_SRV_SEND_NEG_RSP;
                } else {
                    cfg_fc_fn_FC_A553();
                }
                break;
            }
            default:
                cfg_fc_fn_FC_A553();
                break;
            }
            break;

        case 5u:
            uds_ack_can_rx_if_active();
            switch (get_ram3996_FB_8388()) {
            case 1u: {
                uint8_t rsp_mode = cfg_fb_sm_FB_8390();
                if (rsp_mode == 0u) {
                    g_uds_srv_state_3988 = UDS_SRV_SEND_POS_RSP;
                } else if ((rsp_mode == 1u) || (rsp_mode == 2u)) {
                    set_ram3998_FB_83E2(UDS_NRC_SUBFUNC_NOT_SUPP);
                    g_uds_srv_state_3988 = UDS_SRV_SEND_NEG_RSP;
                } else if (rsp_mode == 3u) {
                    g_uds_s3_timer_3982 = 0u;
                    g_uds_p2_elapsed_3984 = 0u;
                    g_uds_p2_limit_398A = k_uds_p2_def_7D_1301;
                    g_uds_nrc78_cnt_3986 = 0u;
                    if (g_uds_s3_expired_3981 == 1u) {
                        g_uds_s3_expired_3981 = 0u;
                        g_uds_srv_state_3988 = UDS_SRV_IDLE;
                    } else if (g_uds_s3_notify_req_3980 == 1u) {
                        g_uds_s3_notify_req_3980 = 0u;
                        g_uds_srv_state_3988 = UDS_SRV_S3_CALLBACK;
                    } else {
                        g_uds_srv_state_3988 = UDS_SRV_SEND_POS_RSP;
                    }
                } else {
                    cfg_fc_fn_FC_A553();
                }
                break;
            }
            case 2u:
            case 9u:
                cfg_fc_fn_FC_AF40(&g_pdu_uds_tx_1F80);
                cfg_fb_fn_FB_82E3(&g_pdu_uds_tx_1F80);
                g_uds_srv_state_3988 = UDS_SRV_IDLE;
                break;
            case 6u:
                break;
            case 8u:
                g_uds_srv_state_3988 = UDS_SRV_SEND_NEG_RSP;
                break;
            default:
                cfg_fc_fn_FC_A553();
                break;
            }
            break;

        case 6u:
            uds_ack_can_rx_if_active();
            if (get_ram3998_FB_83DE() == 0x21u) {
                g_uds_srv_state_3988 = UDS_SRV_SEND_NEG_RSP;
            } else {
                g_uds_srv_state_3988 = UDS_SRV_IDLE;
            }
            set_ram3994_FB_8384(0u);
            break;

        default:
            break;
        }
    }

    /* 4. Third switch: transmit UDS responses onto CAN TX PDU (0x1F64) */
    switch (g_uds_srv_state_3988) {
    case UDS_SRV_SEND_NRC78:
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u) {
            uint8_t sid = cfg_fc_fn_FC_AF73(&g_pdu_uds_rx_1F72);
            cfg_fc_fn_FC_AF81(UDS_SID_NEGATIVE_RSP, &g_pdu_can_tx_1F64);
            cfg_fb_fn_FB_806F(sid, &g_pdu_can_tx_1F64);
            cfg_fb_fn_FB_806F(UDS_NRC_RESPONSE_PENDING, &g_pdu_can_tx_1F64);
            cfg_fc_fn_FC_AF5C(0u, &g_pdu_can_tx_1F64);
            cfg_fc_fn_FC_AF29(&g_pdu_can_tx_1F64);
            g_uds_p2_limit_398A = k_uds_p2_ext_7D_1302;
            g_uds_p2_elapsed_3984 = 0u;
        }
        break;

    case UDS_SRV_SEND_POS_RSP:
        if ((get_ram399C_FB_83E6() != UDS_SUPPRESS_POS_RSP) &&
            (cfg_fc_fn_FC_AF23(&g_pdu_uds_tx_1F80) == 1u) &&
            (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 0u)) {
            uint8_t pos_sid = cfg_fc_fn_FC_AF73(&g_pdu_uds_rx_1F72) + UDS_SID_POS_OFFSET;
            cfg_fb_fn_FB_8246(k_uds_max_rsp_7D_1309, &g_pdu_can_tx_1F64, &g_pdu_uds_tx_1F80);
            cfg_fc_fn_FC_AF81(pos_sid, &g_pdu_can_tx_1F64);
            cfg_fc_fn_FC_AF29(&g_pdu_can_tx_1F64);
            cfg_fc_fn_FC_AF40(&g_pdu_uds_tx_1F80);
            cfg_fb_fn_FB_82E3(&g_pdu_uds_tx_1F80);
        }
        g_uds_p2_elapsed_3984 = 0u;
        g_uds_p2_limit_398A = k_uds_p2_def_7D_1301;
        break;

    case UDS_SRV_SEND_NEG_RSP: {
        uint16_t nrc = get_ram3998_FB_83DE();
        if (nrc == 3u) {
            cfg_fc_fn_FC_AF40(&g_pdu_uds_tx_1F80);
            cfg_fc_fn_FC_AF40(&g_pdu_can_tx_1F64);
        } else if (get_ram399C_FB_83E6() != UDS_SUPPRESS_POS_RSP) {
            uint8_t sid = cfg_fc_fn_FC_AF73(&g_pdu_uds_rx_1F72);
            uds_send_negative_response(sid, nrc);
            cfg_fc_fn_FC_AF40(&g_pdu_uds_tx_1F80);
        }
        g_uds_p2_elapsed_3984 = 0u;
        g_uds_p2_limit_398A = k_uds_p2_def_7D_1301;
        break;
    }

    default:
        break;
    }
}

/**
 * @brief Primary ISO-TP (ISO 15765-2) TX Frame Formatter & Dispatcher
 *        (g_isotp_tx_state_3967: 1=poll PDU/FC, 2=SF, 3=FF, 5=FC, 6=CF).
 *
 * Original symbol: com_tick_FC_9603 @ 0x7F1603 [FC:9603] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0x9603, 0xFC -> RTC (binary returns u16 1=idle, 0=busy)
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FC_9603(void)
{
    uint16_t i;

    if (g_isotp_tx_state_3967 == ISOTP_TX_IDLE) {
        if (cfg_fc_fn_FC_AF23(&g_pdu_can_tx_1F64) == 1u) {
            g_isotp_tx_len_3969 = cfg_fc_fn_FC_AFB9(&g_pdu_can_tx_1F64);
            g_isotp_tx_off_396B = 0u;

            if ((g_isotp_tx_len_3969 == 0u) || (g_isotp_tx_len_3969 > ISOTP_MAX_FF_LEN)) {
                cfg_fc_fn_FC_AF40(&g_pdu_can_tx_1F64);
                cfg_fb_fn_FB_8335(6u, &g_pdu_can_tx_1F64);
                g_isotp_tx_state_3967 = ISOTP_TX_IDLE;
            } else if ((g_isotp_tx_len_3969 <= 6u) ||
                       ((k_isotp_ext_addr_7D_130F == 0u) && (g_isotp_tx_len_3969 == 7u))) {
                g_isotp_tx_state_3967 = ISOTP_TX_SF;
                g_isotp_tx_step_done_396E = 1u;
            } else {
                g_isotp_tx_state_3967 = ISOTP_TX_FF_WAIT_CONF;
                g_isotp_tx_step_done_396E = 1u;
            }
        } else if (cfg_fc_fn_FC_AD53(&g_isotp_timer_3919) == 1u) {
            g_isotp_tx_state_3967 = ISOTP_TX_FC_WAIT_CONF;
            g_isotp_tx_step_done_396E = 1u;
        }
    }

    if (g_isotp_tx_step_done_396E == 0u) {
        cfg_fc_fn_FC_ADB5((g_isotp_tx_state_3967 <= ISOTP_TX_IDLE) ? 0u : 1u, &g_isotp_timer_3919);
        return;
    }

    switch (g_isotp_tx_state_3967) {
    case ISOTP_TX_SF: {
        uint8_t start = (k_isotp_ext_addr_7D_130F == 1u) ? 2u : 1u;
        if (k_isotp_ext_addr_7D_130F == 1u) {
            g_isotp_tx_frame_3972.data[0] = k_isotp_pad_byte_7D_1300;
            g_isotp_tx_frame_3972.data[1] = g_isotp_tx_len_3969;
        } else {
            g_isotp_tx_frame_3972.data[0] = g_isotp_tx_len_3969;
        }
        isotp_tx_send_frame(start, g_isotp_tx_len_3969);
        break;
    }

    case ISOTP_TX_FF_WAIT_CONF: {
        uint8_t pci_hi = ((g_isotp_tx_len_3969 >> 8) & 0x0Fu) | ISOTP_PCI_FF;
        uint8_t pci_lo = g_isotp_tx_len_3969 & 0xFFu;
        uint8_t start = (k_isotp_ext_addr_7D_130F == 1u) ? 3u : 2u;

        if (k_isotp_ext_addr_7D_130F == 1u) {
            g_isotp_tx_frame_3972.data[0] = k_isotp_pad_byte_7D_1300;
            g_isotp_tx_frame_3972.data[1] = pci_hi;
            g_isotp_tx_frame_3972.data[2] = pci_lo;
        } else {
            g_isotp_tx_frame_3972.data[0] = pci_hi;
            g_isotp_tx_frame_3972.data[1] = pci_lo;
        }
        g_isotp_tx_cf_sn_396F = 0u;
        isotp_tx_send_frame(start, 8u - start);
        cfg_fc_fn_FC_AD4E(1u, &g_isotp_timer_3919);
        break;
    }

    case ISOTP_TX_FC_WAIT_CONF: {
        uint8_t fs = cfg_fc_fn_FC_AD5D(&g_isotp_timer_3919) + ISOTP_PCI_FC;
        uint8_t stmin = k_isotp_stmin_7D_1311 * k_isotp_stmin_scale_7D_1306;
        uint8_t start;

        if (k_isotp_ext_addr_7D_130F == 1u) {
            g_isotp_tx_frame_3972.data[0] = k_isotp_pad_byte_7D_1300;
            g_isotp_tx_frame_3972.data[1] = fs;
            g_isotp_tx_frame_3972.data[2] = k_isotp_bs_7D_1310;
            g_isotp_tx_frame_3972.data[3] = stmin;
            start = 4u;
        } else {
            g_isotp_tx_frame_3972.data[0] = fs;
            g_isotp_tx_frame_3972.data[1] = k_isotp_bs_7D_1310;
            g_isotp_tx_frame_3972.data[2] = stmin;
            start = 3u;
        }
        for (i = start; i < 8u; i++) {
            g_isotp_tx_frame_3972.data[i] = 0u;
        }
        g_isotp_tx_pending_396D = 1u;
        invoke_optional_far_cb(k_isotp_tx_cb_7D_131C);
        cfg_fc_fn_FC_AD70(g_uds_tick32_4FFA, &g_isotp_timer_3919);
        break;
    }

    case ISOTP_TX_CF: {
        uint16_t rem = g_isotp_tx_len_3969 - g_isotp_tx_off_396B;
        uint8_t  start = (k_isotp_ext_addr_7D_130F == 1u) ? 2u : 1u;
        uint16_t max_chunk = 8u - start;
        uint16_t copy_len = (rem < max_chunk) ? rem : max_chunk;

        g_isotp_tx_rem_3970 = rem;
        g_isotp_tx_cf_sn_396F = (g_isotp_tx_cf_sn_396F + 1u) & ISOTP_LOW_MASK;

        if (k_isotp_ext_addr_7D_130F == 1u) {
            g_isotp_tx_frame_3972.data[0] = k_isotp_pad_byte_7D_1300;
            g_isotp_tx_frame_3972.data[1] = g_isotp_tx_cf_sn_396F | ISOTP_PCI_CF;
        } else {
            g_isotp_tx_frame_3972.data[0] = g_isotp_tx_cf_sn_396F | ISOTP_PCI_CF;
        }
        isotp_tx_send_frame(start, copy_len);
        break;
    }

    default:
        break;
    }

    cfg_fc_fn_FC_ADB5((g_isotp_tx_state_3967 <= ISOTP_TX_IDLE) ? 0u : 1u, &g_isotp_timer_3919);
}

/**
 * @brief Returns the active UDS Diagnostic Session state (0x1F90).
 *
 * Original symbol: com_tick_FC_AD35 @ 0x7F2D35 [FC:AD35] (CONFIRMED)
 * Calling convention: CALL 0xAD35, 0xFC -> RTC (returns int16_t in D)
 * Caller: sched_com_tick @ FD:9417 (used to drive g_app_com_flags_14BF:0x10 and
 *         g_task2_com_status_37FD:0x04).
 *
 * @return Active UDS session (1=Default, 2=Programming, 3=Extended, 0x40=Engineering).
 */
int16_t com_tick_FC_AD35(void)
{
    return g_uds_session_1F90;
}

/**
 * @brief Bulk-clears 61 CAN/diagnostic RX signal shadow buffers across PPAGE
 *        0xFA, 0xF9, and 0xF8 on falling transition out of active session.
 *
 * Original symbol: com_tick_F9_BD21 @ 0x7E7D21 [F9:BD21] (CONFIRMED)
 * Calling convention: CALL 0xBD21, 0xF9 -> RTC
 * Caller: sched_com_tick @ FD:9417 (when g_com_prev_state_1F52 >= 2 && com_state <= 1).
 */
void com_tick_F9_BD21(void)
{
    set_ram45EE_FA_BFFA();
    set_ram45ED_F9_BE7A();
    set_ram153A_F8_824D();
    set_ram1527_F8_828D();
    set_ram153F_F8_83BE();
    set_ram1538_F8_8BF7();
    set_ram1536_F8_8C33();
    set_ram153D_F8_8D11();
    set_ram153E_F8_8D4D();
    set_ram1537_F8_8DE1();
    set_ram4627_F9_BEB4();
    set_ram460B_F9_BEEE();
    set_ram461E_F9_BF28();
    set_ram461C_F9_BF62();
    set_ram4625_F9_BF9C();
    set_ram462B_F9_BFD6();
    set_ram4629_F9_BFDA();
    set_ram462D_F9_BFDE();
    set_ram462F_F9_BFE2();
    set_ram4618_F9_BFE6();
    set_ram4615_F9_BFEA();
    set_ram4631_F9_BFEE();
    set_ram4617_F9_BFF2();
    set_ram460F_F9_BFF6();
    set_ram4613_F9_BFFA();
    set_ram4611_F8_821C();
    set_ram1527_F8_828D();
    set_ram4608_F8_82DB();
    set_ram4609_F8_831D();
    set_ram1540_F8_8355();
    set_ram461A_F8_83FA();
    set_ram14F6_F8_8449();
    set_ram4608_F8_848E();
    set_ram45FF_F8_84D2();
    set_ram45F4_F8_851D();
    set_ram14F7_F8_856D();
    set_ram151A_F8_859A();
    set_ram1504_F8_85DB();
    set_ram460D_F8_865E();
    set_ram463C_F8_8698();
    set_ram4601_F8_871D();
    set_ram4601_F8_87AB();
    set_ram4621_F8_87EE();
    set_ram4623_F8_8828();
    set_ram45FE_F8_886B();
    set_ram45FE_F8_88D3();
    set_ram1127_F8_8961();
    set_ram45F4_F8_89EF();
    set_ram4608_F8_8A3B();
    set_ram4600_F8_8AFF();
    set_ram1525_F8_8BB8();
    set_ram45FE_F8_8B77();
    set_ram45F5_F8_8C78();
    set_ram14F0_F8_8CDA();
    set_ram154A_F8_8DA1();
    set_ram4608_F8_8623();
    set_ram45EF_F8_8E17();
    set_ram1543_F8_8E3E();
    set_ram1542_F8_8E6F();
    set_ram1524_F8_8EB3();
    set_ram1518_F8_8EE5();
    sig_f8_fn_F8_901A();
}

/**
 * @brief Dequeues and executes DTC / DEM event queue entries (commands 1..5)
 *        from the 5-slot ring buffer at 0x4FE3/0x4FE8, updating DTC status
 *        and snapshot DID records.
 *
 * Original symbol: com_tick_FD_A562 @ 0x7F6562 [FD:6562 / call FD:A562] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0xA562, 0xFD -> RTC
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FD_A562(void)
{
    if (g_dtc_evt_busy_393B == 0u) {
        invoke_optional_far_cb(k_dem_pre_cb_7D_20D3);

        if (g_dtc_evt_tail_393C != g_dtc_evt_head_393D) {
            uint16_t tail = g_dtc_evt_tail_393C;
            g_dtc_evt_cmd_3944 = g_dtc_evt_q_4FE3->cmd[tail];
            g_dtc_evt_arg_3946 = g_dtc_evt_q_4FE3->arg[tail];
            g_dtc_evt_tail_393C = (tail + 1u) % k_dem_evt_q_cap_7D_20E5;
            g_dtc_evt_busy_393B = 1u;
        }

        invoke_optional_far_cb(k_dem_post_cb_7D_20D6);
    }

    if (g_dtc_evt_busy_393B != 1u) {
        return;
    }

    switch (g_dtc_evt_cmd_3944) {
    case 1u:
        mw_fd_fn_FD_B141();
        invoke_optional_far_cb(k_dem_cmd1_cb_7D_20D9);
        break;

    case 2u: {
        uint16_t arg = g_dtc_evt_arg_3946;
        uint16_t slot = mw_fd_tbl_FD_BA99(arg);
        uint16_t dtc_idx;
        uint16_t snap_base;
        uint8_t  snap_cnt = 0u;
        uint16_t i;
        uint8_t  snap_buf[2];

        if (slot == 0xFFFFu) {
            break;
        }

        mw_fd_fn_FD_BA08(arg, slot);
        dtc_idx = mw_fd_tbl_FD_BA26(slot);
        g_dtc_snap_zero_3940 = 0u;
        g_dtc_snap_zero_3942 = 0u;

        if (((k_dem_dtc_desc_7D_2345[dtc_idx * 9u] & DTC_ACTIVE_FLAG_MASK) >> 1) == 1u) {
            g_dtc_active_count_3930++;
        }

        /* Read snapshot record count for dtc_idx via far callback k_dem_snap_cnt_cb_7D_20BE */
        snap_cnt = poll_optional_far_cb(k_dem_snap_cnt_cb_7D_20BE);
        snap_base = mw_fd_tbl_FD_AFE5(dtc_idx);
        for (i = 0u; i < snap_cnt; i++) {
            uint16_t did = k_dem_snap_did_tbl_7D_22E4[snap_base + i];
            cw_far_ptr_t out_ptr = cw_logical_to_global((uintptr_t)snap_buf);
            cfg_fc_fn_FC_9AF8(0u, out_ptr, did);
        }

        mw_fd_sm_FD_B585(9u, dtc_idx);
        mw_fd_sm_FD_B585(1u, dtc_idx);
        mw_fd_sm_FD_B736(3u, dtc_idx);
        break;
    }

    case 3u: {
        uint16_t dtc_idx = g_dtc_evt_arg_3946;
        mw_fd_sm_FD_B585(0u, dtc_idx);
        mw_fd_sm_FD_B585(1u, dtc_idx);
        mw_fd_sm_FD_B736(3u, dtc_idx);
        mw_fd_fn_FD_AB17(dtc_idx);
        break;
    }

    case 4u:
        mw_fd_tbl_FD_B279(g_dtc_evt_arg_3946, 4u);
        break;

    case 5u:
        mw_fd_tbl_FD_B279(g_dtc_evt_arg_3946, 5u);
        break;

    default:
        break;
    }

    g_dtc_evt_busy_393B = 0u;
}

/**
 * @brief Diagnostic ECUReset (UDS 0x11) / COP Watchdog Reset Sequencer
 *        (g_ecu_reset_state_39BF: 0=idle, 1=flush & wait 5..20 ticks, 2=arm COP reset).
 *
 * Original symbol: com_tick_FB_ABDC @ 0x7EEBDC [FB:ABDC] (CONFIRMED — decoded from .byte)
 * Calling convention: CALL 0xABDC, 0xFB -> RTC
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FB_ABDC(void)
{
    switch (g_ecu_reset_state_39BF) {
    case ECU_RESET_IDLE:
        if (g_ecu_reset_req_39BD == 1u) {
            g_ecu_reset_state_39BF = ECU_RESET_FLUSH_WAIT;
        }
        break;

    case ECU_RESET_FLUSH_WAIT:
        if (g_ecu_reset_entry_39BE == 0u) {
            g_ecu_reset_entry_39BE = 1u;
            g_rst_flush_4654 |= 0x01u;
            g_rst_flush_4609 |= 0x01u;
            g_rst_flush_464C |= 0x08u;
            g_rst_flush_4601 |= 0x08u;
            g_rst_flush_464D |= 0x10u;
            g_rst_flush_4602 |= 0x10u;
            g_rst_flush_4653 &= ~0x01u;
            g_rst_flush_4608 |= 0x01u;
            g_ram_1578       |= 0x08u;
            g_ecu_reset_wait_cnt_39C0 = 0u;
        } else if (g_ecu_reset_wait_cnt_39C0 < ECU_RESET_WAIT_CAP) {
            g_ecu_reset_wait_cnt_39C0++;
        }

        if (((g_ecu_reset_wait_cnt_39C0 >= ECU_RESET_MIN_WAIT_TICKS) && (sig_f5_fn_F5_A928() != 0u)) ||
            (g_ecu_reset_wait_cnt_39C0 >= ECU_RESET_MAX_WAIT_TICKS)) {
            if ((g_ram_1406 & 0xF0u) == 0u) {
                g_ecu_reset_state_39BF = ECU_RESET_ARM_COP;
                g_ecu_reset_entry_39BE = 0u;
            }
        }
        break;

    case ECU_RESET_ARM_COP:
        if (g_ecu_reset_entry_39BE == 0u) {
            g_ecu_reset_entry_39BE = 1u;
            g_warm_boot_sig0_7FFC = 0x5555u;
            g_warm_boot_sig1_7FFE = 0xAAAAu;
            hal_eb_fn_EB_8821();
            g_ram_3F1F |= 0x10u;
            g_ram_3F20  = 0x10u;
            crg_force_cop_reset();
        }
        break;

    default:
        g_ecu_reset_state_39BF = ECU_RESET_IDLE;
        g_ecu_reset_entry_39BE = 0u;
        break;
    }
}

/**
 * @brief Monitors ignition-on power mode rising edge (PowerMode >= 6 from < 6)
 *        to execute two-pass 50-DTC aging/cycle batches, advance the ignition
 *        cycle counter (0x174C, 1..1000), and synchronize cycle state via 0x38C0.
 *
 * Original symbol: com_tick_FD_94FC @ 0x7F54FC [FD:54FC / call FD:94FC] (CONFIRMED)
 * Calling convention: CALL 0x94FC, 0xFD -> RTC
 * Caller: sched_com_tick @ FD:9417.
 */
void com_tick_FD_94FC(void)
{
    uint16_t dtc_total;

    if (((g_power_mode_1310 >= POWER_MODE_IGN_ON_MIN) &&
         (g_com_prev_power_mode_3918 < POWER_MODE_IGN_ON_MIN)) ||
        (g_dtc_pwr_latch_3912 == 1u)) {

        g_dtc_pwr_latch_3912 = 1u;
        dtc_total = get_ram20E3_FB_ABD3();

        if (g_dtc_pass1_active_1F55 == 1u) {
            if (mw_fd_tbl_FD_A2DF(DTC_BATCH_CHUNK) >= dtc_total) {
                g_dtc_pass1_active_1F55 = 0u;
            }
        } else {
            if (mw_fd_tbl_FD_A09A(DTC_BATCH_CHUNK) >= dtc_total) {
                g_dtc_pass2_done_3914 = 1u;
            }
        }

        if (g_dtc_pass2_done_3914 == 1u) {
            lib_sig_f5_fn_F5_A916(8u);
            g_dtc_pass2_done_3914 = 0u;
            g_dtc_pwr_latch_3912 = 0u;
            g_dtc_pass1_active_1F55 = 1u;

            if (g_ign_cycle_ctr_174C < DTC_IGN_CYCLE_CAP) {
                g_ign_cycle_ctr_174C++;
            } else {
                g_ign_cycle_ctr_174C = 1u;
            }
            g_dtc_cycle_marker_3910 = 0xFFu;
        }
    }

    g_com_prev_power_mode_3918 = g_power_mode_1310;

    if (sys_core_helper_9c17(1u, &g_ram_38C0) == 1u) {
        g_ign_cycle_ctr_174C = g_ram_1547;
        g_dtc_cycle_marker_3910 = 0xFFu;
    }
}
