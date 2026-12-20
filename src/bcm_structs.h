/**
 * @file bcm_structs.h
 * @brief Unified, role-named C99 data structures for Ford Focus MK3 (MY2012)
 *        BCMii firmware (BV6N-14C094-AS, MC9S12XEP768 HCS12X + XGATE).
 *
 * Consolidates all confirmed and inferred RAM, ROM, SIGCFG, and peripheral
 * structs across the reconstructed C99 sources so modules share canonical
 * types, access fields via `->member` instead of raw pointer arithmetic, and
 * minimize redundant type casts.
 *
 * Alignment note:
 *   MC9S12XEP768 (CodeWarrior HCS12X) uses 1-byte struct alignment (no padding
 *   between fields). All firmware-mapped structs below are therefore packed
 *   to match exact on-target byte offsets.
 *
 * Mirror script:
 *   tools/ghidra_scripts/ApplyBcmStructs.java defines these exact structures
 *   under `/BCMii` in Ghidra's DataTypeManager.
 */

#ifndef BCM_STRUCTS_H
#define BCM_STRUCTS_H

#include <stdint.h>
#include "bcm_fixed_upper.h"

/* Typed RAM/MMIO struct pointer helper (eliminates inline casts in .c files) */
#define BCM_RAM_PTR(type, addr)    ((volatile type *)(uintptr_t)(addr))
#define BCM_ROM_PTR(type, addr)    ((const type *)(uintptr_t)(addr))

/* C99 compile-time struct layout verification macro */
#define BCM_STATIC_ASSERT(cond, name) \
    typedef char bcm_static_assert_##name[(cond) ? 1 : -1]

#pragma pack(push, 1)

/* ========================================================================== */
/* 1. Boot, CRG/PLL Clock Driver & AUTOSAR DET (`bcm_hw_init.c`)              */
/* ========================================================================== */

/** 5-byte CRG PLL clock-mode descriptor in PPAGE 0xFF (`0xFF:C652`) [CONFIRMED] */
typedef struct {
    uint8_t use_pll;   /* +0x00: 0 = bypass PLL, nonzero = configure PLL       */
    uint8_t pllctl;    /* +0x01: PLLCTL value (PLLON forced on after write)    */
    uint8_t synr;      /* +0x02: SYNR  (mode 0 = 0xD8 -> VCO 100 MHz)          */
    uint8_t refdv;     /* +0x03: REFDV (mode 0 = 0x02 -> REF 2 MHz)            */
    uint8_t postdiv;   /* +0x04: POSTDIV (mode 0 = 0x00 -> BUSCLK 50 MHz)      */
} crg_clock_mode_entry_t;

/** Top-level AUTOSAR Mcu_ConfigType in PPAGE 0xFF (`0xFF:C661`) [CONFIRMED] */
typedef struct {
    uint8_t  reserved_00[8];                   /* +0x00..0x07 [UNKNOWN]        */
    uint8_t  num_clock_modes;                  /* +0x08: Mode count (=3)       */
    uint16_t aux_tbl_a_ptr;                    /* +0x09: (=0xC640) [UNKNOWN]   */
    uint16_t aux_tbl_b_ptr;                    /* +0x0B: (=0xC64C) [UNKNOWN]   */
    const crg_clock_mode_entry_t *clock_modes; /* +0x0D: (=0xC652) [CONFIRMED] */
} crg_mcu_cfg_t;

/** CRG/MCU driver runtime RAM state (`0x4294..0x429B` / `0x0FC294`) [CONFIRMED] */
typedef struct {
    cw_far_ptr_t cfg_ptr;        /* +0x00..0x02 (0x4294): Active Mcu_ConfigType */
    uint8_t      reset_crgflg;   /* +0x03 (0x4297): Latched reset CRGFLG        */
    uint8_t      cached_pllctl;  /* +0x04 (0x4298): Last written PLLCTL         */
    uint8_t      cached_synr;    /* +0x05 (0x4299): Last written SYNR           */
    uint8_t      cached_refdv;   /* +0x06 (0x429A): Last written REFDV          */
    uint8_t      cached_postdiv; /* +0x07 (0x429B): Last written POSTDIV        */
} crg_driver_ram_t;

/** AUTOSAR DET last-error latch (`0x5774..0x5778` / `0x0FD774`) [CONFIRMED] */
typedef struct {
    uint16_t module_id;    /* +0x00..0x01 (0x5774): 0x0065=MCU, 0x0078=DIO     */
    uint8_t  instance_id;  /* +0x02 (0x5776): Module instance ID               */
    uint8_t  api_id;       /* +0x03 (0x5777): AUTOSAR API service ID           */
    uint8_t  error_id;     /* +0x04 (0x5778): AUTOSAR DET error code           */
} det_error_record_t;

/* ========================================================================== */
/* 2. Scheduler, Task 1, BIST, OS Trace & Fault Ring (`bcm_scheduler_task1.c`)*/
/* ========================================================================== */

/** 7-byte periodic timeslice slot descriptor (`0x36B6`, 11 entries) [CONFIRMED] */
typedef struct {
    uint16_t addr16;      /* +0x00..0x01: Far callback 16-bit logical address  */
    uint8_t  ppage;       /* +0x02:       Far callback PPAGE                   */
    uint8_t  period;      /* +0x03:       Reload period in 10 ms ticks         */
    uint8_t  init_phase;  /* +0x04:       Initial phase offset                 */
    uint8_t  countdown;   /* +0x05:       Remaining ticks until next run       */
    uint8_t  state;       /* +0x06:       Slot state (0..4)                    */
} sched_timeslice_slot_t;

/** Task 1 lifecycle & CPU-load EMA monitor (`0x4507..0x451F`) [CONFIRMED] */
typedef struct {
    uint8_t  state_entered;    /* +0x00 (0x4507): 1 once current state entered */
    uint8_t  lifecycle_state;  /* +0x01 (0x4508): ECU lifecycle state (0..5)   */
    uint32_t state_ticks;      /* +0x02 (0x4509): Ticks in current state       */
    uint8_t  idle_sample_idx;  /* +0x06 (0x450D): 0..19 sample counter (200ms) */
    uint32_t idle_window_sum;  /* +0x07 (0x450E): 20-sample idle loop sum      */
    uint32_t idle_window_max;  /* +0x0B (0x4512): Peak 200 ms idle sum         */
    uint32_t idle_ema_acc;     /* +0x0F (0x4516): 31/32 IIR EMA accumulator    */
    uint32_t idle_ema_max;     /* +0x13 (0x451A): Post-warmup EMA max          */
    uint16_t cpu_idle_cnt;     /* +0x17 (0x451E): Incremented by os_idle_hook  */
} sched_lifecycle_ctx_t;

/** Periodic BIST dispatcher state (`0x4567..0x4568`) [CONFIRMED] */
typedef struct {
    uint8_t step_idx;    /* +0x00 (0x4567): Active BIST step (0..4)            */
    uint8_t fault_mask;  /* +0x01 (0x4568): Latched BIST fault bits (0x01..20) */
} bist_ctx_t;

/** Control-flow trace stack per OSEK task (`0x4577`, stride 0x3A) [CONFIRMED] */
#define OS_TRACE_SLOT_MAX_DEPTH 25u
typedef struct {
    uint16_t stack[OS_TRACE_SLOT_MAX_DEPTH]; /* +0x00..0x31: Nested markers    */
    uint8_t  depth;                          /* +0x32: Current stack depth     */
    uint8_t  ok_flag;                        /* +0x33: Cleared to 0 on fault   */
    int16_t  state;                          /* +0x34: 1->2 armed/active       */
    uint16_t err_marker;                     /* +0x36: Last faulting marker    */
    uint16_t err_code;                       /* +0x38: 0=ovf, 1=mismatch, 2=uf */
} os_trace_slot_t;

/** 16-entry internal fault-code ring buffer (`0x44DA..0x44FD`) [CONFIRMED] */
typedef struct {
    uint16_t count;          /* +0x00 (0x44DA): Saturated entry count (0..16)  */
    uint16_t last_fault;     /* +0x02 (0x44DC): Last fatal/COP fault code      */
    uint16_t entries[16];    /* +0x04..0x23 (0x44DE..0x44FD): Ring entries     */
} fault_log_ring_t;

/** Mutable RAM state for a HAL slot-0 periodic driver (`sched_hal_slot_0`) */
typedef struct {
    uint16_t mode;          /* +0x00..0x01: 1=trigger, 2=periodic, 3=limit     */
    uint8_t  phase_a_done;  /* +0x02: Cleared after fn_start                   */
    uint8_t  tick_cnt;      /* +0x03: Tick counter up to period_ticks          */
    uint8_t  retry_cnt;     /* +0x04: Retry counter up to retry_limit          */
    uint8_t  err_cb_enable; /* +0x05: 1=invoke fn_err at retry_limit           */
} hal_slot_state_t;

/** Constant descriptor for a HAL slot-0 periodic driver (`sched_hal_slot_0`) */
typedef struct {
    uint8_t           reserved_00;  /* +0x00                                   */
    uint8_t           period_ticks; /* +0x01: Period threshold for mode 2      */
    uint8_t           retry_limit;  /* +0x02: Retry threshold for mode 3       */
    const cw_far_fn_t *fn_stop;     /* +0x03..0x04: Secondary far callback     */
    uint8_t           pad_05;       /* +0x05                                   */
    const cw_far_fn_t *fn_start;    /* +0x06..0x07: Primary far callback       */
    uint8_t           pad_08;       /* +0x08                                   */
    const cw_far_fn_t *fn_err;      /* +0x09..0x0A: Error far callback         */
    uint8_t           pad_0b;       /* +0x0B                                   */
    hal_slot_state_t  *state;       /* +0x0C..0x0D: Mutable slot RAM state     */
} hal_slot_desc_t;

/* ========================================================================== */
/* 3. Task 1 <-> Task 2 IPC & ASIL Safety RAM (`bcm_task2_safety.c`)          */
/* ========================================================================== */

/** 25-byte Task 1 -> Task 2 IPC snapshot (`0x599E..0x59B6` -> `0x7A05..0x7A1D`) [CONFIRMED] */
typedef struct {
    uint8_t  escl_rx_b0;     /* +0x00 (0x599E / 0x7A05): SIGCFG 0x7C:1ABE b0   */
    uint8_t  escl_rx_b1;     /* +0x01 (0x599F / 0x7A06): SIGCFG 0x7C:1ABE b1   */
    uint8_t  escl_rx_new;    /* +0x02 (0x59A0 / 0x7A07): 1 on fresh RX         */
    uint8_t  can_12b5;       /* +0x03 (0x59A1 / 0x7A08): SIGCFG 0x7C:1ACA b0   */
    uint8_t  can_12b6;       /* +0x04 (0x59A2 / 0x7A09): SIGCFG 0x7C:1ACA b1   */
    uint8_t  can_12b5_new;   /* +0x05 (0x59A3 / 0x7A0A): 1 on fresh RX         */
    uint8_t  sig_0dfe;       /* +0x06 (0x59A4 / 0x7A0B): Mode gate (valid 2/3) */
    uint16_t veh_spd_a;      /* +0x07 (0x59A5 / 0x7A0C): VehSpeed_Raw A        */
    uint8_t  veh_spd_a_new;  /* +0x09 (0x59A7 / 0x7A0E): 1 on fresh RX         */
    uint8_t  redun_sig_a;    /* +0x0A (0x59A8 / 0x7A0F): Redundant sig A       */
    uint16_t veh_spd_b;      /* +0x0B (0x59A9 / 0x7A10): VehSpeed_Raw B        */
    uint8_t  veh_spd_b_new;  /* +0x0D (0x59AB / 0x7A12): 1 on fresh RX         */
    uint8_t  nibble_a;       /* +0x0E (0x59AC / 0x7A13): Checksum nibble A     */
    uint8_t  nibble_b;       /* +0x0F (0x59AD / 0x7A14): Checksum nibble B     */
    uint8_t  rc_a;           /* +0x10 (0x59AE / 0x7A15): Rolling counter A     */
    uint8_t  rc_b;           /* +0x11 (0x59AF / 0x7A16): Rolling counter B     */
    uint8_t  redun_sig_c;    /* +0x12 (0x59B0 / 0x7A17): Redundant sig C       */
    uint16_t sig_1411;       /* +0x13 (0x59B1 / 0x7A18): Secondary speed word  */
    uint8_t  sig_1411_new;   /* +0x15 (0x59B3 / 0x7A1A): 1 on fresh RX         */
    uint8_t  sig_1240;       /* +0x16 (0x59B4 / 0x7A1B): Auxiliary status byte */
    uint8_t  power_mode;     /* +0x17 (0x59B5 / 0x7A1C): PowerMode_0Off_9Crank */
    uint8_t  porte_shadow;   /* +0x18 (0x59B6 / 0x7A1D): Task 1 PORTE shadow   */
} ipc_snapshot_buf_t;

/** MPU-isolated Task 2 ASIL safety RAM (`0x7A00..0x7A34` / `0x0FFA00`) [CONFIRMED] */
typedef struct {
    uint16_t           march_saved_word; /* +0x00 (0x7A00): Saved march word   */
    uint16_t           march_cursor;     /* +0x02 (0x7A02): Active march addr  */
    uint8_t            checks_all_ok;    /* +0x04 (0x7A04): 1 if all 8 pass    */
    ipc_snapshot_buf_t snap;             /* +0x05..0x1D (0x7A05..0x7A1D)       */
    uint8_t            march_fault;      /* +0x1E (0x7A1E): Nonzero -> COP rst */
    uint8_t            pats_subfault;    /* +0x1F (0x7A1F): PATS gate fault    */
    uint8_t            pats_subgate;     /* +0x20 (0x7A20): Sub-check fault    */
    uint8_t            porte6_gate;      /* +0x21 (0x7A21): PORTE.6 driven hi  */
    uint8_t            prev_porte6_gate; /* +0x22 (0x7A22): Prev tick gate     */
    uint8_t            subchk_a;         /* +0x23 (0x7A23): D8:8363 output     */
    uint8_t            subchk_b;         /* +0x24 (0x7A24): D8:83A3 output     */
    uint8_t            prev_porte6_pin;  /* +0x25 (0x7A25): PORTE.6 loopback   */
    uint8_t            chk_fresh_a;      /* +0x26 (0x7A26): Consumed fresh A   */
    uint8_t            chk_fresh_b;      /* +0x27 (0x7A27): Consumed fresh B   */
    uint8_t            chk_vote_a;       /* +0x28 (0x7A28): 3-sample vote A    */
    uint8_t            chk_vote_b;       /* +0x29 (0x7A29): 3-sample vote B    */
    uint8_t            chk_vote_c;       /* +0x2A (0x7A2A): 3-sample vote C    */
    uint8_t            chk_res[8];       /* +0x2B..0x32 (0x7A2B..0x7A32)       */
    uint8_t            rx1_fresh;        /* +0x33 (0x7A33): D8:8085 freshness  */
    uint8_t            rx2_fresh;        /* +0x34 (0x7A34): D8:8096 freshness  */
} task2_safety_ram_t;

/** 11-byte Volcano CAN TX signal/frame descriptor in SIGCFG (`GPAGE=0x7C`) [CONFIRMED] */
typedef struct {
    uint16_t buf_ptr;     /* +0x00: Target XGATE/Volcano TX buffer in RAM      */
    uint16_t flag0_ptr;   /* +0x02: Primary TX-trigger/update flag byte ptr    */
    uint16_t flag1_ptr;   /* +0x04: Secondary TX-trigger/update flag byte ptr  */
    uint8_t  bit_mask;    /* +0x06: Bit mask within *buf_ptr (bitfield mode)   */
    uint8_t  bit_shift;   /* +0x07: Left shift count (bitfield mode)           */
    uint8_t  flag0_mask;  /* +0x08: Bit mask OR'd into *flag0_ptr              */
    uint8_t  flag1_mask;  /* +0x09: Bit mask OR'd into *flag1_ptr              */
    uint8_t  flags;       /* +0x0A: Bit 4 (0x10) = descriptor enabled          */
} sigcfg_tx_desc_t;

/* ========================================================================== */
/* 4. CAN0/1/2 HAL, XGATE Mailbox & Volcano Runtime (`bcm_can_hal.c`)         */
/* ========================================================================== */

/** MSCAN hardware bus configuration in SIGCFG (`0x7C:4D40`/`4DE8`/`4E2C`) [CONFIRMED] */
typedef struct {
    uint8_t  mode_flags[4];     /* +0x00..0x03                                 */
    uint16_t ctl_prefix;        /* +0x04..0x05                                 */
    uint16_t mscan_base;        /* +0x06..0x07: 0x0180 CAN1, 0x0140 CAN0, 0x01C0 CAN2 */
    uint8_t  rx_mode;           /* +0x08: 2=hash, 3=binary search              */
    uint8_t  rx_count;          /* +0x09: RX ID table entry count              */
    uint8_t  reserved_0A[0x14]; /* +0x0A..0x1D                                 */
    uint8_t  btr0;              /* +0x1E: CANBTR0 (0x80 CAN1, 0x85 CAN0/2)     */
    uint8_t  btr1;              /* +0x1F: CANBTR1 (0x27 CAN1, 0x23 CAN0/2)     */
    uint8_t  reserved_20[0x18]; /* +0x20..0x37                                 */
    uint8_t  canidac;           /* +0x38: CANIDAC (0x10 = four 16-bit filters) */
} mscan_bus_cfg_t;

/** Volcano primary network runtime RAM block (`volcano_net_ram_t`) [CONFIRMED] */
typedef struct {
    uint16_t rx_evt_bitmap[16]; /* +0x00..0x1F: Pending RX event bits          */
    uint16_t notif_bitmap[16];  /* +0x20..0x3F: Active notification mask       */
    uint8_t  tx_pending_flag;   /* +0x40: TX flush pending                     */
    uint8_t  reserved_41;       /* +0x41                                       */
    uint8_t  mode_change_req;   /* +0x42: Nonzero = mode transition requested  */
    uint8_t  active_mode_idx;   /* +0x43: Current network mode index           */
    uint8_t  pending_mode_idx;  /* +0x44: Requested next mode index            */
    uint8_t  reserved_45;       /* +0x45                                       */
    uint8_t  active_mode_page;  /* +0x46: Far PPAGE of active mode descriptor  */
    uint16_t active_mode_addr;  /* +0x47..0x48: Logical addr of active mode    */
} volcano_net_ram_t;

/** Volcano logical sub-network runtime RAM block (`volcano_sub_ram_t`) [CONFIRMED] */
typedef struct {
    uint8_t  rx_payload[8];     /* +0x00..0x07: Staging CAN RX frame payload   */
    uint8_t  active_rx_page;    /* +0x08: Active RX descriptor PPAGE           */
    uint16_t active_rx_addr;    /* +0x09..0x0A: Active RX descriptor addr      */
    uint8_t  reserved_0B;       /* +0x0B                                       */
    uint8_t  active_mode_page;  /* +0x0C: Active mode descriptor PPAGE         */
    uint16_t active_mode_addr;  /* +0x0D..0x0E: Active mode descriptor addr    */
    uint8_t  reserved_0F;       /* +0x0F                                       */
    uint16_t evt_bitmap[16];    /* +0x10..0x2F: Pending RX frame flags         */
    uint8_t  reserved_30[0x20]; /* +0x30..0x4F                                 */
    uint8_t  mode_flag_50;      /* +0x50                                       */
    uint8_t  reserved_51;       /* +0x51                                       */
    uint16_t queue_word_52;     /* +0x52                                       */
    uint16_t queue_word_54;     /* +0x54                                       */
    uint8_t  ctrl_state_56;     /* +0x56: [3:0]=state, [6:4]=evt, [7]=lock     */
    uint8_t  reserved_57[2];    /* +0x57..0x58                                 */
    uint8_t  evt_counter_59;    /* +0x59: Event counter                        */
} volcano_sub_ram_t;

/** XGATE -> S12X shared CAN mailbox header (`0x7C00..0x7C03` / `0x0FFC00`) [CONFIRMED] */
typedef struct {
    uint8_t mbox0_idx;   /* +0x00 (0x7C00): Mailbox 0 descriptor index         */
    uint8_t mbox0_flag;  /* +0x01 (0x7C01): Nonzero = mailbox 0 pending        */
    uint8_t mbox1_idx;   /* +0x02 (0x7C02): Mailbox 1 descriptor index         */
    uint8_t mbox1_flag;  /* +0x03 (0x7C03): Nonzero = mailbox 1 pending        */
} xg_shared_mbox_ram_t;

/** 14 x 8-byte CAN RX payload staging bank (`0x4348..0x43B7` / `0x0FC348`) [CONFIRMED] */
typedef struct {
    uint8_t frame[14][8]; /* +0x00..0x6F: Unpacked 8-byte RX frame payloads    */
} can_rx_payload_bank_t;

/** Static table entry for RX flag polling (`com_e9_fn_E9_93FC`) */
typedef struct {
    uint16_t sig_ctrl_off;
    uint16_t flag_ram_addr;
    uint8_t  flag_mask;
    uint16_t shadow_ram_addr;
} rx_flag_poll_entry_t;

/** Static table entry for RX frame polling & 8-byte unpack (`com_e9_fn_E9_96D3`) */
typedef struct {
    uint16_t sig_ctrl_off;
    uint16_t flag_ram_addr;
    uint8_t  flag_mask;
    uint16_t shadow_ram_addr;
    uint16_t ready_ram_addr; /* 0 = flag/shadow update only                    */
    uint16_t sigcfg_off;
    uint16_t dst_buf_addr;
} rx_frame_poll_entry_t;

/* ========================================================================== */
/* 5. ISO-TP, UDS Server, 246-DTC DEM & ECUReset (`bcm_com_nm.c`)             */
/* ========================================================================== */

/** 14-byte UDS/ISO-TP PDU descriptor (`0x1F56`/`0x1F64`/`0x1F72`/`0x1F80`) [CONFIRMED] */
typedef struct {
    cw_far_ptr_t data_ptr;    /* +0x00..0x02: Far pointer to payload buffer    */
    uint16_t     len;         /* +0x03..0x04: Current payload length in bytes  */
    uint16_t     cap;         /* +0x05..0x06: Maximum buffer capacity in bytes */
    uint8_t      pending;     /* +0x07: 1 = message pending/ready, 0 = idle    */
    uint16_t     meta_addr;   /* +0x08..0x09: Addressing / metadata word       */
    uint8_t      rx_notify;   /* +0x0A: 1 = new RX activity flag               */
    uint8_t      bus_busy;    /* +0x0B: Atomic busy/new-event latch            */
    uint16_t     result;      /* +0x0C..0x0D: Result/error code (0x0D = OK)    */
} uds_pdu_desc_t;

/** 14-byte decoded ISO 15765-2 CAN frame (`0x3951` RX / `0x3972` TX) [CONFIRMED] */
typedef struct {
    uint8_t  data[8];         /* +0x00..0x07: Raw 8-byte CAN frame payload     */
    uint8_t  pci;             /* +0x08: Extracted PCI byte                     */
    uint8_t  pci_type;        /* +0x09: Masked PCI nibble (0x00/10/20/30)      */
    uint8_t  pci_low;         /* +0x0A: Low nibble (SF len / FC FS)            */
    uint16_t ff_len;          /* +0x0B..0x0C: 12-bit First Frame total length  */
    uint8_t  cf_sn;           /* +0x0D: Consecutive Frame sequence nibble      */
} isotp_frame_t;

/** 17-byte ISO-TP timer & flow-control context (`0x3919`) [CONFIRMED] */
typedef struct {
    uint8_t  fc_tx_pending;   /* +0x00: 1 = FC transmission requested          */
    uint8_t  wait_fc_active;  /* +0x01: 1 = awaiting FC frame from peer        */
    uint16_t bs_counter;      /* +0x02..0x03: Block-size frame counter         */
    uint32_t tx_deadline;     /* +0x04..0x07: N_As / TX confirmation deadline  */
    uint32_t rx_deadline;     /* +0x08..0x0B: N_Bs / FC wait deadline          */
    uint32_t cf_deadline;     /* +0x0C..0x0F: N_Cr / CF wait deadline          */
    uint8_t  tp_active;       /* +0x10: 1 = ISO-TP transaction in progress     */
} isotp_timer_ctx_t;

/** Logical DEM DTC event slot descriptor (command + DTC index + snapshot byte) */
typedef struct {
    uint8_t  cmd;             /* +0x00: 0=empty, 1..5 = DEM event command      */
    uint16_t dtc_idx;         /* +0x01..0x02: DTC table index (0..245)         */
    uint8_t  param;           /* +0x03: Status/snapshot parameter byte         */
} dem_dtc_event_slot_t;

/** 5-slot DEM DTC event ring-buffer SoA layout (`0x4FE3..0x4FF1`) [CONFIRMED] */
typedef struct {
    uint8_t  cmd[5];          /* +0x00..0x04 (0x4FE3..0x4FE7): Event command   */
    uint16_t arg[5];          /* +0x05..0x0E (0x4FE8..0x4FF1): DTC/arg word    */
} dem_dtc_event_queue_t;

/* ========================================================================== */
/* 6. 156-Channel Signal/DTC Monitor Engine (`bcm_com_signals.c`)             */
/* ========================================================================== */

/** 6-channel 1 s signal debounce counter bank (`0x3A43..0x3A48`) [CONFIRMED] */
typedef struct {
    uint8_t ch_cnt[6];        /* +0x00..0x05: 6 x 1 s debounce counters        */
} com_sig_debounce_bank_t;

/** 4-byte per-channel monitor RAM state (`0x3A4C..0x3CF9`, 156 ch) [CONFIRMED] */
typedef struct {
    uint8_t state[3];         /* +0x00..0x02: 3-byte debounce/timer state      */
    uint8_t bitflags;         /* +0x03: Set |= 0x0F by com_sig_bitflag_set     */
} com_sig_channel_ram_t;

/** Signal-engine refresh latches & warmup state (`0x3CFA..0x3D03`) [CONFIRMED] */
typedef struct {
    uint8_t refresh_active;   /* +0x00 (0x3CFA): Active cadence refresh latch  */
    uint8_t refresh_20ms;     /* +0x01 (0x3CFB): Armed for 20 ms slot          */
    uint8_t refresh_200ms_a;  /* +0x02 (0x3CFC): Armed for 200 ms phase-3 slot */
    uint8_t refresh_200ms_b;  /* +0x03 (0x3CFD): Armed for 200 ms phase-5 slot */
    uint8_t refresh_2000ms;   /* +0x04 (0x3CFE): Armed for 2000 ms slot        */
    uint8_t ign_ctr_shadow;   /* +0x05 (0x3CFF): Shadow of g_ign_cycle_ctr     */
    uint8_t reserved_3d00;    /* +0x06 (0x3D00)                                */
    uint8_t warmup_ticks;     /* +0x07 (0x3D01): <=3 gates 9 startup channels  */
    uint8_t dtc_7d_status;    /* +0x08 (0x3D02): Polled status of DTC 0x007D   */
    uint8_t dtc_7f_status;    /* +0x09 (0x3D03): Polled status of DTC 0x007F   */
} com_sig_refresh_ctx_t;

/* ========================================================================== */
/* 7. HS-CAN Supervision & Redundant Speed Monitor (`bcm_can_supervision.c`)  */
/* ========================================================================== */

/** Per-flag polling descriptor for HS-CAN supervision Groups A/B/C [CONFIRMED] */
typedef struct {
    volatile uint8_t  *rx_flag_byte;
    uint8_t            bit_idx;
    volatile uint16_t *tmr_ms;
    volatile uint16_t *lim_ms;
    volatile uint16_t *reload_ms;
    volatile uint8_t  *out_byte;
    uint8_t            out_mask;
    volatile uint16_t *clr_on_to_ms;
} can_mon_flag_cfg_t;

/** Group A CAN supervision RAM block (`0x5CB7..0x5D42`, 140 bytes) [CONFIRMED] */
typedef struct {
    uint32_t cal_timeout_32_ms; /* +0x00 (0x5CB7): cal(0x302D) * 10000         */
    uint16_t cfg_tmo_0_ms;      /* +0x04 (0x5CBB): cal(0x30A7) * 100           */
    uint16_t cfg_tmo_8_ms;      /* +0x06 (0x5CBD): cal(0x30A8) * 100           */
    uint16_t cfg_tmo_1_ms;      /* +0x08 (0x5CBF): cal(0x30AA) * 100           */
    uint16_t cfg_tmo_2_ms;      /* +0x0A (0x5CC1): cal(0x30AB) * 100           */
    uint16_t cfg_tmo_3_ms;      /* +0x0C (0x5CC3): cal(0x30AD) * 100           */
    uint16_t cfg_tmo_4_ms;      /* +0x0E (0x5CC5): cal(0x30AE) * 100           */
    uint16_t cfg_tmo_9_ms;      /* +0x10 (0x5CC7): cal(0x30AF) * 100           */
    uint16_t cfg_tmo_6_ms;      /* +0x12 (0x5CC9): cal(0x30B0) * 100           */
    uint16_t cfg_tmo_5_ms;      /* +0x14 (0x5CCB): cal(0x30A6) * 100           */
    uint16_t cfg_tmo_7_ms;      /* +0x16 (0x5CCD): cal(0x309F) * 100           */
    uint16_t cfg_hold_ms;       /* +0x18 (0x5CCF): round(cal(0x309D)*100)      */
    uint16_t cfg_flt_deb_ms;    /* +0x1A (0x5CD1): round(cal(0x3097)*200)      */
    uint16_t cfg_3099_ms;       /* +0x1C (0x5CD3): round(cal(0x3099)*100)      */
    uint16_t cfg_3094_ms;       /* +0x1E (0x5CD5): round(cal(0x3094)*100)      */
    uint16_t cfg_3095_ms;       /* +0x20 (0x5CD7): cal(0x3095) * 100           */
    uint16_t cfg_fast_step_ms;  /* +0x22 (0x5CD9): cal(0x309A) * 20            */
    uint16_t cfg_out_deb_ms;    /* +0x24 (0x5CDB): cal(0x30B7) * 100           */
    uint32_t lim_32_ms;         /* +0x26 (0x5CDD): 32-bit timeout limit        */
    uint32_t run_tmr_32_ms;     /* +0x2A (0x5CE1): 32-bit run timer            */
    uint16_t tmr_1416_ms;       /* +0x2E (0x5CE5): Debounce for 0x1416:02      */
    uint16_t lim_f7_ms;         /* +0x30 (0x5CE7): Limit for 0x3729[1]         */
    uint16_t lim_f5_ms;         /* +0x32 (0x5CE9): Limit for 0x373C[1]         */
    uint16_t lim_f1_ms;         /* +0x34 (0x5CEB): Limit for 0x3739[0]         */
    uint16_t lim_f2_ms;         /* +0x36 (0x5CED): Limit for 0x3717[0]         */
    uint16_t lim_f0_ms;         /* +0x38 (0x5CEF): Limit for 0x373D[0]         */
    uint16_t lim_f8_ms;         /* +0x3A (0x5CF1): Limit for 0x37E2[0]         */
    uint16_t lim_f6_ms;         /* +0x3C (0x5CF3): Limit for 0x3718[0]         */
    uint16_t lim_f3_ms;         /* +0x3E (0x5CF5): Limit for 0x373A[0]         */
    uint16_t lim_f4_ms;         /* +0x40 (0x5CF7): Limit for 0x3719[0]         */
    uint16_t lim_f9_ms;         /* +0x42 (0x5CF9): Limit for 0x37E5[0]         */
    uint8_t  reserved_5cfb[6];  /* +0x44..0x49 (0x5CFB..0x5D00)                */
    uint16_t lim_out_ms;        /* +0x4A (0x5D01): Output debounce limit       */
    uint16_t lim_sub2_ms;       /* +0x4C (0x5D03): Sub-SM2 debounce limit      */
    uint16_t lim_hold_ms;       /* +0x4E (0x5D05): Latch hold limit            */
    uint16_t lim_flt_ms;        /* +0x50 (0x5D07): Fault debounce limit        */
    uint16_t tmr_out0_ms;       /* +0x52 (0x5D09): Output 0 debounce timer     */
    uint16_t tmr_out1_ms;       /* +0x54 (0x5D0B): Output 1 debounce timer     */
    uint16_t tmr_out2_ms;       /* +0x56 (0x5D0D): Output 2 debounce timer     */
    uint8_t  reserved_5d0f[4];  /* +0x58..0x5B (0x5D0F..0x5D12)                */
    uint16_t tmr_sub2_rec_ms;   /* +0x5C (0x5D13): Sub-SM2 recovery timer      */
    uint16_t tmr_f7_ms;         /* +0x5E (0x5D15): Timer for 0x3729[1]         */
    uint16_t tmr_f5_ms;         /* +0x60 (0x5D17): Timer for 0x373C[1]         */
    uint16_t tmr_f1_ms;         /* +0x62 (0x5D19): Timer for 0x3739[0]         */
    uint16_t tmr_f2_ms;         /* +0x64 (0x5D1B): Timer for 0x3717[0]         */
    uint16_t tmr_f0_ms;         /* +0x66 (0x5D1D): Timer for 0x373D[0]         */
    uint16_t tmr_f8_ms;         /* +0x68 (0x5D1F): Timer for 0x37E2[0]         */
    uint16_t tmr_f6_ms;         /* +0x6A (0x5D21): Timer for 0x3718[0]         */
    uint16_t tmr_f3_ms;         /* +0x6C (0x5D23): Timer for 0x373A[0]         */
    uint16_t tmr_f4_ms;         /* +0x6E (0x5D25): Timer for 0x3719[0]         */
    uint16_t tmr_f9_ms;         /* +0x70 (0x5D27): Timer for 0x37E5[0]         */
    uint8_t  reserved_5d29[6];  /* +0x72..0x77 (0x5D29..0x5D2E)                */
    uint16_t tmr_sub2_flt_ms;   /* +0x78 (0x5D2F): Sub-SM2 fault timer         */
    uint16_t tmr_hold0_ms;      /* +0x7A (0x5D31): Sub-group 0 hold timer      */
    uint16_t tmr_hold1_ms;      /* +0x7C (0x5D33): Sub-group 1 hold timer      */
    uint16_t tmr_hold2_ms;      /* +0x7E (0x5D35): Sub-group 2 hold timer      */
    uint16_t tmr_flt_ms;        /* +0x80 (0x5D37): Fault debounce timer        */
    uint8_t  reserved_5d39;     /* +0x82 (0x5D39)                              */
    uint8_t  state_b;           /* +0x83 (0x5D3A): [5:4]=subSM_A, [1:0]=subSM_B*/
    uint8_t  state_a;           /* +0x84 (0x5D3B): [5:4]=poll, [3:2]=dtc, [1:0]=tx */
    uint8_t  state_c;           /* +0x85 (0x5D3C): [7:6]=sw1, [5:4]=C, [1:0]=D */
    uint8_t  latch;             /* +0x86 (0x5D3D): Sub-group latches           */
    uint8_t  tout_lo;           /* +0x87 (0x5D3E): Per-flag timeouts (lo 8)    */
    uint8_t  tout_hi;           /* +0x88 (0x5D3F): Hi flag TO & ctrl bits      */
    uint8_t  reserved_5d40;     /* +0x89 (0x5D40)                              */
    uint8_t  init_gate;         /* +0x8A (0x5D41): Bit 0x04 = first-tick done  */
    uint8_t  cal_reload;        /* +0x8B (0x5D42): 1 = reload 14C095 cal       */
} can_mon_a_ram_t;

/** Group B CAN supervision RAM block (`0x5C33..0x5CB4`, 130 bytes) [CONFIRMED] */
typedef struct {
    uint32_t cal_timeout_32_ms; /* +0x00 (0x5C33): cal(0x302D) * 10000         */
    uint16_t cfg_tmo_0_ms;      /* +0x04 (0x5C37): cal(0x309E) * 100           */
    uint16_t cfg_tmo_3_ms;      /* +0x06 (0x5C39): cal(0x30A0) * 100           */
    uint16_t cfg_tmo_2_ms;      /* +0x08 (0x5C3B): cal(0x30A3) * 100           */
    uint16_t cfg_tmo_1_ms;      /* +0x0A (0x5C3D): cal(0x30A5) * 100           */
    uint16_t cfg_tmo_4_ms;      /* +0x0C (0x5C3F): cal(0x309F) * 100           */
    uint16_t cfg_tmo_6_ms;      /* +0x0E (0x5C41): cal(0x30A2) * 100           */
    uint16_t cfg_hold_ms;       /* +0x10 (0x5C43): cal(0x3089) * 100           */
    uint16_t cfg_308f_ms;       /* +0x12 (0x5C45): cal(0x308F) * 20            */
    uint16_t cfg_3090_ms;       /* +0x14 (0x5C47): cal(0x3090) * 20            */
    uint16_t cfg_3091_ms;       /* +0x16 (0x5C49): cal(0x3091) * 20            */
    uint16_t cfg_suba_ms;       /* +0x18 (0x5C4B): cal(0x3092) * 100           */
    uint16_t cfg_subb_ms;       /* +0x1A (0x5C4D): cal(0x3093) * 100           */
    uint16_t cfg_flt_ms;        /* +0x1C (0x5C4F): round(cal(0x308C)*200)      */
    uint16_t cfg_act_ms;        /* +0x1E (0x5C51): round(cal(0x3088)*100)      */
    uint16_t cfg_308a_ms;       /* +0x20 (0x5C53): cal(0x308A) * 100           */
    uint16_t cfg_tmo_5_ms;      /* +0x22 (0x5C55): cal(0x30A6) * 100           */
    uint16_t cfg_out_deb_ms;    /* +0x24 (0x5C57): cal(0x30B7) * 100           */
    uint32_t lim_32_ms;         /* +0x26 (0x5C59): 32-bit timeout limit        */
    uint32_t run_tmr_32_ms;     /* +0x2A (0x5C5D): 32-bit run timer            */
    uint8_t  reserved_5c61[4];  /* +0x2E..0x31 (0x5C61..0x5C64)                */
    uint16_t lim_suba_ms;       /* +0x32 (0x5C65): Sub-SM A limit              */
    uint16_t lim_subb_ms;       /* +0x34 (0x5C67): Sub-SM B limit              */
    uint16_t lim_act_ms;        /* +0x36 (0x5C69): Active timer limit          */
    uint16_t lim_out_ms;        /* +0x38 (0x5C6B): Output debounce limit       */
    uint16_t lim_hold_ms;       /* +0x3A (0x5C6D): Latch hold limit            */
    uint16_t lim_flt_ms;        /* +0x3C (0x5C6F): Fault debounce limit        */
    uint16_t lim_f0_ms;         /* +0x3E (0x5C71): Limit for 0x37E6[0]         */
    uint16_t lim_f6_ms;         /* +0x40 (0x5C73): Limit for 0x3714[0]         */
    uint16_t lim_f2_ms;         /* +0x42 (0x5C75): Limit for 0x3737[0]         */
    uint16_t lim_f4_ms;         /* +0x44 (0x5C77): Limit for 0x3729[0]         */
    uint16_t lim_f5_ms;         /* +0x46 (0x5C79): Limit for 0x373C[0]         */
    uint16_t lim_f1_ms;         /* +0x48 (0x5C7B): Limit for 0x3716[0]         */
    uint16_t lim_f3_ms;         /* +0x4A (0x5C7D): Limit for 0x37E1[0]         */
    uint16_t tmr_out0_ms;       /* +0x4C (0x5C7F): Output 0 debounce timer     */
    uint16_t tmr_out1_ms;       /* +0x4E (0x5C81): Output 1 debounce timer     */
    uint16_t tmr_out2_ms;       /* +0x50 (0x5C83): Output 2 debounce timer     */
    uint8_t  reserved_5c85[2];  /* +0x52..0x53 (0x5C85..0x5C86)                */
    uint16_t tmr_suba_out_ms;   /* +0x54 (0x5C87): Sub-SM A output timer       */
    uint16_t tmr_subb_out_ms;   /* +0x56 (0x5C89): Sub-SM B output timer       */
    uint8_t  reserved_5c8b[6];  /* +0x58..0x5D (0x5C8B..0x5C90)                */
    uint16_t tmr_suba_ms;       /* +0x5E (0x5C91): Sub-SM A timer              */
    uint16_t tmr_subb_ms;       /* +0x60 (0x5C93): Sub-SM B timer              */
    uint16_t tmr_act_ms;        /* +0x62 (0x5C95): Active holdoff timer        */
    uint16_t tmr_flt_ms;        /* +0x64 (0x5C97): Fault debounce timer        */
    uint16_t tmr_f5_ms;         /* +0x66 (0x5C99): Timer for 0x373C[0]         */
    uint16_t tmr_hold0_ms;      /* +0x68 (0x5C9B): Hold timer 0                */
    uint16_t tmr_hold1_ms;      /* +0x6A (0x5C9D): Hold timer 1                */
    uint16_t tmr_hold2_ms;      /* +0x6C (0x5C9F): Hold timer 2                */
    uint16_t tmr_f0_ms;         /* +0x6E (0x5CA1): Timer for 0x37E6[0]         */
    uint16_t tmr_f6_ms;         /* +0x70 (0x5CA3): Timer for 0x3714[0]         */
    uint16_t tmr_f2_ms;         /* +0x72 (0x5CA5): Timer for 0x3737[0]         */
    uint16_t tmr_f4_ms;         /* +0x74 (0x5CA7): Timer for 0x3729[0]         */
    uint16_t tmr_f1_ms;         /* +0x76 (0x5CA9): Timer for 0x3716[0]         */
    uint16_t tmr_f3_ms;         /* +0x78 (0x5CAB): Timer for 0x37E1[0]         */
    uint8_t  state_a;           /* +0x7A (0x5CAD): State machine bank A        */
    uint8_t  state_b;           /* +0x7B (0x5CAE): State machine bank B        */
    uint8_t  state_c;           /* +0x7C (0x5CAF): State machine bank C        */
    uint8_t  tout_lo;           /* +0x7D (0x5CB0): Timeout flags lo            */
    uint8_t  tout_hi;           /* +0x7E (0x5CB1): Timeout flags hi            */
    uint8_t  reserved_5cb2;     /* +0x7F (0x5CB2)                              */
    uint8_t  init_gate;         /* +0x80 (0x5CB3): First-tick init gate        */
    uint8_t  cal_reload;        /* +0x81 (0x5CB4): 1 = reload 14C095 cal       */
} can_mon_b_ram_t;

/** Group C CAN supervision RAM block (`0x5B99..0x5C30`, 152 bytes) [CONFIRMED] */
typedef struct {
    uint32_t cal_timeout_32_ms; /* +0x00 (0x5B99): cal(0x302D) * 10000         */
    uint16_t cfg_tmo_0_ms;      /* +0x04 (0x5B9D): cal(0x3268) * 100           */
    uint16_t cfg_tmo_8_ms;      /* +0x06 (0x5B9F): cal(0x3269) * 100           */
    uint16_t cfg_tmo_1_ms;      /* +0x08 (0x5BA1): cal(0x326A) * 100           */
    uint16_t cfg_tmo_2_ms;      /* +0x0A (0x5BA3): cal(0x326B) * 100           */
    uint16_t cfg_tmo_3_ms;      /* +0x0C (0x5BA5): cal(0x326C) * 100           */
    uint16_t cfg_tmo_5_ms;      /* +0x0E (0x5BA7): cal(0x326D) * 100           */
    uint16_t cfg_tmo_9_ms;      /* +0x10 (0x5BA9): cal(0x326E) * 100           */
    uint16_t cfg_tmo_6_ms;      /* +0x12 (0x5BAB): cal(0x326F) * 100           */
    uint16_t cfg_tmo_4_ms;      /* +0x14 (0x5BAD): cal(0x3270) * 100           */
    uint16_t cfg_tmo_7_ms;      /* +0x16 (0x5BAF): cal(0x309F) * 100           */
    uint16_t cfg_3271_ms;       /* +0x18 (0x5BB1): round(cal(0x3271)*100)      */
    uint16_t cfg_hold_ms;       /* +0x1A (0x5BB3): round(cal(0x3274)*200)      */
    uint16_t cfg_3273_ms;       /* +0x1C (0x5BB5): round(cal(0x3273)*100)      */
    uint16_t cfg_327b_ms;       /* +0x1E (0x5BB7): round(cal(0x327B)*100)      */
    uint16_t cfg_3279_ms;       /* +0x20 (0x5BB9): round(cal(0x3279)*100)      */
    uint16_t cfg_sub1_ms;       /* +0x22 (0x5BBB): round(cal(0x3272)*100)      */
    uint16_t cfg_min_3276_77_ms;/* +0x24 (0x5BBD): min(cfg_3276, cfg_3277)     */
    uint16_t cfg_3276_ms;       /* +0x26 (0x5BBF): cal(0x3276) * 20            */
    uint16_t cfg_3277_ms;       /* +0x28 (0x5BC1): cal(0x3277) * 20            */
    uint16_t cfg_out_deb_ms;    /* +0x2A (0x5BC3): cal(0x30B7) * 100           */
    uint32_t lim_32_ms;         /* +0x2C (0x5BC5): 32-bit timeout limit        */
    uint32_t run_tmr_32_ms;     /* +0x30 (0x5BC9): 32-bit run timer            */
    uint16_t lim_f7_ms;         /* +0x34 (0x5BCD): Limit for 0x3729[3]         */
    uint16_t lim_f2_ms;         /* +0x36 (0x5BCF): Limit for 0x375F[0]         */
    uint16_t lim_f3_ms;         /* +0x38 (0x5BD1): Limit for 0x3722[0]         */
    uint16_t lim_f0_ms;         /* +0x3A (0x5BD3): Limit for 0x375D[0]         */
    uint16_t lim_f8_ms;         /* +0x3C (0x5BD5): Limit for 0x375E[0]         */
    uint16_t lim_f6_ms;         /* +0x3E (0x5BD7): Limit for 0x3721[0]         */
    uint16_t lim_f4_ms;         /* +0x40 (0x5BD9): Limit for 0x3761[0]         */
    uint16_t lim_f5_ms;         /* +0x42 (0x5BDB): Limit for 0x3723[0]         */
    uint16_t lim_f9_ms;         /* +0x44 (0x5BDD): Limit for 0x3762[0]         */
    uint8_t  reserved_5bdf[2];  /* +0x46..0x47 (0x5BDF..0x5BE0)                */
    uint16_t lim_f10_ms;        /* +0x48 (0x5BE1): Limit for 0x3760[0]         */
    uint16_t lim_sw1_ms;        /* +0x4A (0x5BE3): Sub-SM switch 1 limit       */
    uint8_t  reserved_5be5[2];  /* +0x4C..0x4D (0x5BE5..0x5BE6)                */
    uint16_t lim_out_ms;        /* +0x4E (0x5BE7): Output debounce limit       */
    uint16_t lim_sub1_ms;       /* +0x50 (0x5BE9): Sub-SM 1 limit              */
    uint8_t  reserved_5beb[2];  /* +0x52..0x53 (0x5BEB..0x5BEC)                */
    uint16_t lim_hold_ms;       /* +0x54 (0x5BED): Latch hold limit            */
    uint16_t lim_sw2_ms;        /* +0x56 (0x5BEF): Sub-SM switch 2 limit       */
    uint16_t tmr_out0_ms;       /* +0x58 (0x5BF1): Output 0 debounce timer     */
    uint16_t tmr_out1_ms;       /* +0x5A (0x5BF3): Output 1 debounce timer     */
    uint16_t tmr_out2_ms;       /* +0x5C (0x5BF5): Output 2 debounce timer     */
    uint8_t  reserved_5bf7[4];  /* +0x5E..0x61 (0x5BF7..0x5BFA)                */
    uint16_t tmr_14ce02_ms;     /* +0x62 (0x5BFB): Timer for 0x14CE:02         */
    uint16_t tmr_14ce01_ms;     /* +0x64 (0x5BFD): Timer for 0x14CE:01         */
    uint16_t tmr_131b04_ms;     /* +0x66 (0x5BFF): Timer for 0x131B:04         */
    uint16_t tmr_f7_ms;         /* +0x68 (0x5C01): Timer for 0x3729[3]         */
    uint16_t tmr_f2_ms;         /* +0x6A (0x5C03): Timer for 0x375F[0]         */
    uint16_t tmr_f3_ms;         /* +0x6C (0x5C05): Timer for 0x3722[0]         */
    uint16_t tmr_f0_ms;         /* +0x6E (0x5C07): Timer for 0x375D[0]         */
    uint16_t tmr_f8_ms;         /* +0x70 (0x5C09): Timer for 0x375E[0]         */
    uint16_t tmr_f6_ms;         /* +0x72 (0x5C0B): Timer for 0x3721[0]         */
    uint16_t tmr_f4_ms;         /* +0x74 (0x5C0D): Timer for 0x3761[0]         */
    uint16_t tmr_f5_ms;         /* +0x76 (0x5C0F): Timer for 0x3723[0]         */
    uint16_t tmr_f9_ms;         /* +0x78 (0x5C11): Timer for 0x3762[0]         */
    uint8_t  reserved_5c13[2];  /* +0x7A..0x7B (0x5C13..0x5C14)                */
    uint16_t tmr_f10_ms;        /* +0x7C (0x5C15): Timer for 0x3760[0]         */
    uint16_t tmr_sw1_ms;        /* +0x7E (0x5C17): Sub-SM switch 1 timer       */
    uint8_t  reserved_5c19[2];  /* +0x80..0x81 (0x5C19..0x5C1A)                */
    uint16_t tmr_sub1_ms;       /* +0x82 (0x5C1B): Sub-SM 1 timer              */
    uint8_t  reserved_5c1d[2];  /* +0x84..0x85 (0x5C1D..0x5C1E)                */
    uint16_t tmr_hold0_ms;      /* +0x86 (0x5C1F): Hold timer 0                */
    uint16_t tmr_hold1_ms;      /* +0x88 (0x5C21): Hold timer 1                */
    uint16_t tmr_hold2_ms;      /* +0x8A (0x5C23): Hold timer 2                */
    uint16_t tmr_sw2_ms;        /* +0x8C (0x5C25): Sub-SM switch 2 timer       */
    uint8_t  reserved_5c27;     /* +0x8E (0x5C27)                              */
    uint8_t  state_a;           /* +0x8F (0x5C28): State machine bank A        */
    uint8_t  state_b;           /* +0x90 (0x5C29): State machine bank B        */
    uint8_t  state_c;           /* +0x91 (0x5C2A): State machine bank C        */
    uint8_t  tout_lo;           /* +0x92 (0x5C2B): Timeout flags lo            */
    uint8_t  tout_hi;           /* +0x93 (0x5C2C): Timeout flags hi            */
    uint8_t  latch;             /* +0x94 (0x5C2D): Sub-group latches           */
    uint8_t  reserved_5c2e;     /* +0x95 (0x5C2E)                              */
    uint8_t  init_gate;         /* +0x96 (0x5C2F): First-tick init gate        */
    uint8_t  cal_reload;        /* +0x97 (0x5C30): 1 = reload 14C095 cal       */
} can_mon_c_ram_t;

/** 5-byte redundant vehicle-speed CAN tuple Ch A (`0x121A..0x121E`) [CONFIRMED] */
typedef struct {
    uint8_t sig_status;       /* +0x00 (0x121A): Signal quality status byte    */
    uint8_t speed_b0;         /* +0x01 (0x121B): VehSpeed_Raw MSB / speed <= 0x46 */
    uint8_t speed_b1;         /* +0x02 (0x121C): VehSpeed_Raw LSB              */
    uint8_t checksum;         /* +0x03 (0x121D): Ford 0xFF checksum byte       */
    uint8_t rolling_cnt;      /* +0x04 (0x121E): 4-bit rolling counter (1..3)  */
} rmon_ch_a_tuple_t;

/** 5-byte redundant vehicle-speed CAN tuple Ch B (`0x121F..0x1223`) [CONFIRMED] */
typedef struct {
    uint8_t speed_b0;         /* +0x00 (0x121F): VehSpeed_Raw B MSB            */
    uint8_t speed_b1;         /* +0x01 (0x1220): VehSpeed_Raw B LSB            */
    uint8_t sig_status;       /* +0x02 (0x1221): Signal quality status byte    */
    uint8_t checksum;         /* +0x03 (0x1222): Ford 0xFF checksum byte       */
    uint8_t rolling_cnt;      /* +0x04 (0x1223): 4-bit rolling counter (1..3)  */
} rmon_ch_b_tuple_t;

/** Redundant monitor 5-byte fault counter bank (`0x1467..0x146B`) [CONFIRMED] */
typedef struct {
    uint8_t chk_a_cnt;        /* +0x00 (0x1467): Checksum A +2/-1 (0..10)      */
    uint8_t roll_a_cnt;       /* +0x01 (0x1468): Rolling-cnt A +2/-1 (0..10)   */
    uint8_t reserved_1469;    /* +0x02 (0x1469): Gap byte                      */
    uint8_t chk_b_cnt;        /* +0x03 (0x146A): Checksum B +2/-1 (0..10)      */
    uint8_t roll_b_cnt;       /* +0x04 (0x146B): Rolling-cnt B +2/-1 (0..10)   */
} rmon_fault_counters_t;

/** Redundant CAN monitor 50-byte state RAM (`0x6C0E..0x6C3F`) [CONFIRMED] */
typedef struct {
    uint16_t sig_1411_x2;     /* +0x00 (0x6C0E): Sampled (0x1411 << 1)         */
    uint16_t lim_c_low_ms;    /* +0x02 (0x6C10): Channel C low-threshold limit */
    uint16_t lim_c_act_ms;    /* +0x04 (0x6C12): Channel C active limit        */
    uint16_t lim_c_to_ms;     /* +0x06 (0x6C14): Channel C timeout limit       */
    uint16_t lim_a_act_ms;    /* +0x08 (0x6C16): Channel A active limit        */
    uint16_t lim_a_mon_ms;    /* +0x0A (0x6C18): Channel A monitor limit       */
    uint16_t lim_a_to_ms;     /* +0x0C (0x6C1A): Channel A timeout limit       */
    uint16_t lim_b_act_ms;    /* +0x0E (0x6C1C): Channel B active limit        */
    uint16_t lim_b_mon_ms;    /* +0x10 (0x6C1E): Channel B monitor limit       */
    uint16_t lim_b_to_ms;     /* +0x12 (0x6C20): Channel B timeout limit       */
    uint16_t tmr_c_low_ms;    /* +0x14 (0x6C22): Channel C low-threshold timer */
    uint16_t tmr_c_act_ms;    /* +0x16 (0x6C24): Channel C active timer        */
    uint16_t tmr_c_to_ms;     /* +0x18 (0x6C26): Channel C timeout timer       */
    uint16_t tmr_a_act_ms;    /* +0x1A (0x6C28): Channel A active timer        */
    uint16_t tmr_a_mon_ms;    /* +0x1C (0x6C2A): Channel A monitor timer       */
    uint16_t tmr_a_to_ms;     /* +0x1E (0x6C2C): Channel A timeout timer       */
    uint16_t tmr_b_act_ms;    /* +0x20 (0x6C2E): Channel B active timer        */
    uint16_t tmr_b_mon_ms;    /* +0x22 (0x6C30): Channel B monitor timer       */
    uint16_t tmr_b_to_ms;     /* +0x24 (0x6C32): Channel B timeout timer       */
    uint8_t  flag_c_ok;       /* +0x26 (0x6C34): Channel C gate OK flag        */
    uint8_t  samp_1240;       /* +0x27 (0x6C35): Sampled 0x1240                */
    uint8_t  samp_121a;       /* +0x28 (0x6C36): Sampled 0x121A                */
    uint8_t  samp_1221;       /* +0x29 (0x6C37): Sampled 0x1221                */
    uint8_t  prev_cnt_a;      /* +0x2A (0x6C38): Previous rolling counter A    */
    uint8_t  prev_cnt_b;      /* +0x2B (0x6C39): Previous rolling counter B    */
    uint8_t  state_a;         /* +0x2C (0x6C3A): Eval/timeout state bits A     */
    uint8_t  state_b;         /* +0x2D (0x6C3B): Fault/checksum state bits B   */
    uint8_t  hist_flags;      /* +0x2E (0x6C3C): 4-sample RX presence history  */
    uint8_t  flags_6c3d;      /* +0x2F (0x6C3D): History & ESCL flags          */
    uint8_t  flags_6c3e;      /* +0x30 (0x6C3E): Channel status latch flags    */
    uint8_t  flags_6c3f;      /* +0x31 (0x6C3F): Init/run state flags          */
} rmon_state_ram_t;

#pragma pack(pop)

/* Compile-time size verification against confirmed MC9S12XEP768 byte layouts */
BCM_STATIC_ASSERT(sizeof(crg_driver_ram_t)        == 8u,   crg_driver_ram_t);
BCM_STATIC_ASSERT(sizeof(det_error_record_t)      == 5u,   det_error_record_t);
BCM_STATIC_ASSERT(sizeof(sched_timeslice_slot_t)  == 7u,   sched_timeslice_slot_t);
BCM_STATIC_ASSERT(sizeof(sched_lifecycle_ctx_t)   == 25u,  sched_lifecycle_ctx_t);
BCM_STATIC_ASSERT(sizeof(bist_ctx_t)              == 2u,   bist_ctx_t);
BCM_STATIC_ASSERT(sizeof(os_trace_slot_t)         == 58u,  os_trace_slot_t);
BCM_STATIC_ASSERT(sizeof(fault_log_ring_t)        == 36u,  fault_log_ring_t);
BCM_STATIC_ASSERT(sizeof(ipc_snapshot_buf_t)      == 25u,  ipc_snapshot_buf_t);
BCM_STATIC_ASSERT(sizeof(task2_safety_ram_t)      == 53u,  task2_safety_ram_t);
BCM_STATIC_ASSERT(sizeof(sigcfg_tx_desc_t)        == 11u,  sigcfg_tx_desc_t);
BCM_STATIC_ASSERT(sizeof(xg_shared_mbox_ram_t)    == 4u,   xg_shared_mbox_ram_t);
BCM_STATIC_ASSERT(sizeof(can_rx_payload_bank_t)   == 112u, can_rx_payload_bank_t);
BCM_STATIC_ASSERT(sizeof(uds_pdu_desc_t)          == 14u,  uds_pdu_desc_t);
BCM_STATIC_ASSERT(sizeof(isotp_frame_t)           == 14u,  isotp_frame_t);
BCM_STATIC_ASSERT(sizeof(isotp_timer_ctx_t)       == 17u,  isotp_timer_ctx_t);
BCM_STATIC_ASSERT(sizeof(dem_dtc_event_queue_t)   == 15u,  dem_dtc_event_queue_t);
BCM_STATIC_ASSERT(sizeof(com_sig_debounce_bank_t) == 6u,   com_sig_debounce_bank_t);
BCM_STATIC_ASSERT(sizeof(com_sig_channel_ram_t)   == 4u,   com_sig_channel_ram_t);
BCM_STATIC_ASSERT(sizeof(com_sig_refresh_ctx_t)   == 10u,  com_sig_refresh_ctx_t);
BCM_STATIC_ASSERT(sizeof(rmon_ch_a_tuple_t)       == 5u,   rmon_ch_a_tuple_t);
BCM_STATIC_ASSERT(sizeof(rmon_ch_b_tuple_t)       == 5u,   rmon_ch_b_tuple_t);
BCM_STATIC_ASSERT(sizeof(rmon_fault_counters_t)   == 5u,   rmon_fault_counters_t);
BCM_STATIC_ASSERT(sizeof(rmon_state_ram_t)        == 50u,  rmon_state_ram_t);
BCM_STATIC_ASSERT(sizeof(can_mon_a_ram_t)         == 140u, can_mon_a_ram_t);
BCM_STATIC_ASSERT(sizeof(can_mon_b_ram_t)         == 130u, can_mon_b_ram_t);
BCM_STATIC_ASSERT(sizeof(can_mon_c_ram_t)         == 152u, can_mon_c_ram_t);

#endif /* BCM_STRUCTS_H */
