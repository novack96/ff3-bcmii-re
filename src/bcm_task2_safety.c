/**
 * @file bcm_task2_safety.c
 * @brief Reverse-engineered OSEK Task 2 ASIL safety-critical monitor, RAM march
 *        test, inter-task IPC snapshot, and ESCL/PATS output gating for Ford
 *        Focus MK3 (MY2012) BCMii (BV6N-14C094-AS.VBF).
 *
 * Covers all 10 functions in disasm/decompiled_backbone/group3_task2_safety.c:
 *   1. task2_basic_fast        @ 0x759320 [D6:9320] (reconstructed from page_D6.asm)
 *   2. task2_snapshot_in       @ 0x760000 [D8:8000]
 *   3. safety_task2_main       @ 0x7600DA [D8:80DA]
 *   4. safety_task2_run_checks @ 0x760753 [D8:8753]
 *   5. safety_task2_fn_D8_8843 @ 0x760843 [D8:8843]
 *   6. safety_task2_fn_D8_8852 @ 0x760852 [D8:8852]
 *   7. safety_task2_fn_D8_8862 @ 0x760862 [D8:8862]
 *   8. safety_task2_fn_D8_8871 @ 0x760871 [D8:8871]
 *   9. fast_fn_E9_ACAB         @ 0x7A6CAB [E9:ACAB]
 *  10. fast_sm_E9_AD66         @ 0x7A6D66 [E9:AD66]
 *
 * Architecture & decompiler notes:
 *   - Reset_Entry (FF:C24E) sets MMCCTL1 = 0x0F (RAMHM=1, ROMHM=1), remapping
 *     local 0x4000..0x7FFF to internal RAM (0x0FC000..0x0FFFFF). Ghidra assumed
 *     ROMHM=0 and mislabeled Task 2 RAM (0x599E..0x59E9, 0x7143, 0x7A00..0x7A9F)
 *     as Flash DAT_7fxxxx / _UNK_7ffa02 / mw_fd_fn_FD_BA08 / mw_fd_tbl_FD_BA26,
 *     and inverted BRSET conditions; all logic below is verified against
 *     disasm/pages/page_D6.asm, page_D8.asm, and page_E9.asm.
 *
 * Evidence rubric:
 *   - CONFIRMED : Directly verified from disassembly bytes, MMIO/RAM addresses,
 *                 and BV6N-14C403-BA (SIGCFG, GPAGE=0x7C) binary tables.
 *   - INFERRED  : Deduced from caller/callee dataflow or structural conventions.
 *   - UNKNOWN   : Exact vehicle/signal semantic name not yet established.
 */

#include "bcm_fixed_upper.h"

/* ========================================================================== */
/* Local Hardware Registers, Constants & SIGCFG Descriptor Types              */
/* ========================================================================== */

/* MC9S12XEP768 Port E Data Register (local 0x0008, bit 6 = Task 2 safety gate) [CONFIRMED] */
#define REG_PORTE                 REG8(0x0008)
#define PORTE_SAFETY_GATE_BIT     0x40u

/* OSEK & ASIL control-flow trace identifiers [CONFIRMED] */
#define OS_RES_IPC_SNAPSHOT       1u     /* Resource 1 shared between Task 1 & Task 2 */
#define TASK2_TRACE_IDX           1u     /* Control-flow monitor slot for Task 2 */

/* Scheduler power/lifecycle modes bypassing Task 2 safety monitor [CONFIRMED: values 3, 5] */
#define PWR_MODE_BYPASS_3         3u     /* UNKNOWN exact mode label (sleep/standby) */
#define PWR_MODE_BYPASS_5         5u     /* UNKNOWN exact mode label (off/sleep) */

/* Walking RAM march test bounds & patterns over Task 2 safety RAM [CONFIRMED] */
#define TASK2_MARCH_START_ADDR    0x7A04u
#define TASK2_MARCH_END_ADDR      0x7A9Fu
#define TASK2_MARCH_PAT_A         0xAAAAu
#define TASK2_MARCH_PAT_B         0x5555u

/* Status bit masks in RAM flags [CONFIRMED] */
#define RAM_3803_MARCH_FAULT_BIT  0x40u  /* Checked by EB:96DA -> crg_force_cop_reset */
#define RAM_37FC_CHECKS_OK_BIT    0x01u  /* 1 when all 8 safety checks pass */
#define RAM_14AA_PORTE6_BLOCK_BIT 0x40u  /* 1 when PORTE.6 output is forced low by safety gate */
#define RAM_14AA_PATS_FAULT_BIT   0x80u  /* Mirrors Task 2 PATS gate fault 0x7A1F */

/* BV6N-14C403-BA (SIGCFG, GPAGE=0x7C) CAN TX signal/frame descriptors [CONFIRMED] */
#define SIGCFG_GPAGE              0x7Cu
#define SIGCFG_DESC_PATS_STAT_A   0x13B6u /* buf=0x2652, flg0=0x2650, flg1=0x2020, mask=0x07 */
#define SIGCFG_DESC_PATS_PAYLOAD  0x13C2u /* buf=0x2653, flg0=0x2650, flg1=0x2020, 5-byte copy */
#define SIGCFG_DESC_ESCL_PAYLOAD  0x1AFAu /* buf=0x271C, flg0=0x271C, flg1=0x2256, 8-byte copy */
#define SIGCFG_DESC_PATS_STAT_B   0x2832u /* buf=0x28BB, flg0=0x28B9, flg1=0x239E, CAN ID 0x040 */
#define SIGCFG_FLAG_ENABLED       0x10u

/* sigcfg_tx_desc_t (11-byte SIGCFG descriptor) is defined in bcm_structs.h */

/* 23-bit global read intrinsics matching cpu_gstore8/16 in mc9s12xep768_regs.h */
extern uint8_t  cpu_gread8(uint8_t gpage, uint16_t off);   /* GLDAA/GLDAB off, IX */
extern uint16_t cpu_gread16(uint8_t gpage, uint16_t off);  /* GLDD/GLDY off, IX   */

/* ========================================================================== */
/* External RAM Symbols (MMCCTL1=0x0F -> local 0x4000..0x7FFF is internal RAM)*/
/* ========================================================================== */

/* Scheduler & Task 2 critical-section / safety control RAM */
extern volatile uint8_t  g_power_mode_36AB;       /* 0x36AB [CONFIRMED: Task 1/2 mode] */
extern volatile uint8_t  g_safety_status_37FC;    /* 0x37FC [CONFIRMED: bit 0 = checks ok] */
extern volatile uint8_t  g_safety_reset_3803;     /* 0x3803 [CONFIRMED: bit 6 -> COP reset] */
extern volatile uint8_t  g_safety_flags_14AA;     /* 0x14AA [CONFIRMED: bits 6/7 safety gates] */
extern volatile uint8_t  g_task2_saved_ccr_7143;  /* 0x7143 [CONFIRMED: Task 2 CCR save slot] */

/* Task 1 -> Task 2 IPC staging buffer (0x599E..0x59B6, written by EA:A05C, read by D8:8000) [CONFIRMED] */
#define g_ipc_snap                BCM_RAM_PTR(ipc_snapshot_buf_t, 0x599Eu)

/* Task 2 private snapshot & safety RAM block (0x7A00..0x7A34) [CONFIRMED] */
#define g_t2_ram                  BCM_RAM_PTR(task2_safety_ram_t, 0x7A00u)

/* Task 1 ESCL & PATS CAN TX staging buffers (gated by safety_task2_main) [CONFIRMED] */
extern volatile uint8_t  g_escl_tx_buf_137C[8];   /* 0x137C..0x1383 ESCL frame bytes */
extern volatile uint8_t  g_pats_tx_buf_13B2[5];   /* 0x13B2..0x13B6 PATS payload bytes */
extern volatile uint8_t  g_pats_tx_stat_13B7;     /* 0x13B7 PATS 3-bit status field */

/* ========================================================================== */
/* External Callee Prototypes                                                 */
/* ========================================================================== */

/* Critical-section, control-flow trace, MPU & scheduler hooks (D6/D7/EA) [CONFIRMED] */
extern void    os_enter_critical(volatile uint8_t *ccr_save);               /* D7:BF9F (was os_stack_mon_enter) */
extern void    os_exit_critical(const volatile uint8_t *ccr_save);          /* D7:BFB1 (was os_stack_mon_exit)  */
extern void    os_trace_start(uint16_t task_idx, uint16_t checkpoint_id);   /* D6:BB69 */
extern void    os_trace_end(uint16_t task_idx, uint16_t checkpoint_id);     /* D6:BBD8 */
extern void    sched_pre_tick_hook(uint16_t task_idx);                      /* D6:9DCA */
extern void    sched_post_tick_hook(uint16_t task_idx);                     /* D6:9E0E */
extern void    sched_task2_wdg_check(void);                                 /* D6:B913 */
extern void    mpu_desc_disable(void);                                      /* EA:9E5A */
extern void    mpu_desc_enable(void);                                       /* EA:9E55 */

/* Task 2 safety sub-helpers in PPAGE 0xD8 [CONFIRMED] */
extern uint8_t safety_task2_acc_D8_8085(void);                              /* D8:8085 consumes 0x7A07/0x59CC */
extern uint8_t safety_task2_acc_D8_8096(void);                              /* D8:8096 consumes 0x7A0A/0x59CF */
extern uint8_t safety_task2_acc_D8_80A7(void);                              /* D8:80A7 consumes 0x7A0E/0x59BC */
extern uint8_t safety_task2_acc_D8_80B8(void);                              /* D8:80B8 consumes 0x7A12/0x59C0 */
extern void    safety_task2_fn_D8_8363(volatile uint8_t *out_a);            /* D8:8363 */
extern void    safety_task2_fn_D8_83A3(volatile uint8_t *out_b);            /* D8:83A3 */
extern void    safety_task2_fn_D8_845A(volatile uint8_t *out_ok);           /* D8:845A checks 0x7A0B == 2||3 */
extern void    safety_task2_chk_nibble_a(uint8_t fresh, uint8_t val, volatile uint8_t *out_ok); /* D8:8475 */
extern void    safety_task2_chk_nibble_b(uint8_t fresh, uint8_t val, volatile uint8_t *out_ok); /* D8:851D */
extern void    safety_task2_chk_rc_a(uint8_t fresh, volatile uint8_t *out_ok);                  /* D8:85C5 */
extern void    safety_task2_chk_rc_b(uint8_t fresh, volatile uint8_t *out_ok);                  /* D8:8685 */
extern void    safety_task2_chk_vote_a(uint8_t fresh, volatile uint8_t *val_inout);             /* D8:8876 */
extern void    safety_task2_chk_vote_b(uint8_t fresh, volatile uint8_t *val_inout);             /* D8:8917 */
extern void    safety_task2_chk_vote_c(volatile uint8_t *val_inout);                            /* D8:89B8 */
extern void    safety_task2_chk_range_a(uint8_t val_a, volatile uint8_t *out_ok);               /* D8:8A74 */
extern void    safety_task2_chk_range_b(uint8_t val_b, volatile uint8_t *out_ok);               /* D8:8AFD */
extern void    safety_task2_sm_D8_8B86(uint8_t val_c, volatile uint8_t *out_ok);                /* D8:8B86 */
extern void    safety_task2_sm_D8_8C17(uint8_t rx2_fresh, uint8_t rx1_fresh,
                                       volatile uint8_t *out_fault);        /* D8:8C17 */
extern void    safety_task2_gate_142c(uint8_t safety_checks_ok);            /* D8:8D56 */

/* Forward declarations for the 10 functions in this module */
void task2_basic_fast(void);
void task2_snapshot_in(void);
void safety_task2_main(void);
void safety_task2_run_checks(volatile uint8_t *out_all_ok);
void safety_task2_fn_D8_8843(void);
void safety_task2_fn_D8_8852(volatile uint8_t *out_a, volatile uint8_t *out_b);
void safety_task2_fn_D8_8862(volatile uint8_t *out_fault);
void safety_task2_fn_D8_8871(uint8_t safety_checks_ok);
void fast_fn_E9_ACAB(uint8_t value, uint8_t sigcfg_gpage, uint16_t sigcfg_off);
void fast_sm_E9_AD66(uint8_t byte_offset, uint8_t len, const uint8_t *src,
                     uint8_t sigcfg_gpage, uint16_t sigcfg_off);

/* ========================================================================== */
/* Reconstructed Task 2 & ASIL Safety Functions                               */
/* ========================================================================== */

/**
 * @brief OSEK Basic Task 2 entry point (non-preemptive, priority 2, Alarm 1).
 *
 * Original symbol: task2_basic_fast @ 0x759320 [D6:9320] [CONFIRMED]
 * Calling convention: Invoked via 3-byte far table osTaskEntryTable[2] (0xFF:CC19).
 *
 * Execution sequence (reconstructed byte-for-byte from disasm/pages/page_D6.asm
 * 0x759320..0x7593A5):
 *   1. Bypass safety partition immediately via TerminateTask() if power mode
 *      0x36AB is 3 or 5.
 *   2. Enter critical section (save CCR to 0x7143, SEI), open Task 2 trace
 *      checkpoint (1, 0), run sched_pre_tick_hook(1), and disable MPU (EA:9E5A).
 *   3. Under trace checkpoint (1, 1): acquire Resource 1, snapshot Task 1 IPC
 *      RAM into 0x7A05..0x7A1D (D8:8000), and release Resource 1.
 *   4. Under trace checkpoint (1, 2): execute safety_task2_main() (D8:80DA).
 *   5. Re-enable MPU (EA:9E55), run sched_post_tick_hook(1), close trace
 *      checkpoint (1, 0), run sched_task2_wdg_check(), restore CCR, and call
 *      TerminateTask().
 */
void task2_basic_fast(void)
{
    uint8_t power_mode = g_power_mode_36AB;
    if ((power_mode == PWR_MODE_BYPASS_3) || (power_mode == PWR_MODE_BYPASS_5)) {
        TerminateTask();
        return;
    }

    os_enter_critical(&g_task2_saved_ccr_7143);
    os_trace_start(TASK2_TRACE_IDX, 0u);
    sched_pre_tick_hook(TASK2_TRACE_IDX);
    mpu_desc_disable();

    /* Step 1: Atomic inter-task IPC snapshot under OSEK Resource 1 [CONFIRMED] */
    os_trace_start(TASK2_TRACE_IDX, 1u);
    GetResource(OS_RES_IPC_SNAPSHOT);
    task2_snapshot_in();
    ReleaseResource(OS_RES_IPC_SNAPSHOT);
    os_trace_end(TASK2_TRACE_IDX, 1u);

    /* Step 2: Run ASIL safety checks, RAM march, and ESCL/PATS gates [CONFIRMED] */
    os_trace_start(TASK2_TRACE_IDX, 2u);
    safety_task2_main();
    os_trace_end(TASK2_TRACE_IDX, 2u);

    mpu_desc_enable();
    sched_post_tick_hook(TASK2_TRACE_IDX);
    os_trace_end(TASK2_TRACE_IDX, 0u);
    sched_task2_wdg_check();
    os_exit_critical(&g_task2_saved_ccr_7143);

    TerminateTask();
}

/**
 * @brief Copies Task 1 -> Task 2 IPC staging RAM (0x599E..0x59B6) into Task 2's
 *        private safety RAM buffer (0x7A05..0x7A1D) while holding Resource 1.
 *
 * Original symbol: task2_snapshot_in @ 0x760000 [D8:8000] [CONFIRMED]
 * Calling convention: CALL 0x8000, 0xD8 -> RTC
 *
 * Note: Ghidra misidentified all 0x7A05..0x7A1D writes as repeated writes to
 *       mw_fd_fn_FD_BA08; actual destination addresses are verified directly from
 *       disasm/pages/page_D8.asm lines 13..57.
 */
void task2_snapshot_in(void)
{
    const volatile ipc_snapshot_buf_t *src = g_ipc_snap;
    volatile task2_safety_ram_t *t2 = g_t2_ram;

    t2->snap.sig_0dfe      = src->sig_0dfe;
    t2->snap.veh_spd_a     = src->veh_spd_a;
    t2->snap.veh_spd_a_new = src->veh_spd_a_new;
    t2->snap.redun_sig_a   = src->redun_sig_a;
    t2->snap.veh_spd_b     = src->veh_spd_b;
    t2->snap.veh_spd_b_new = src->veh_spd_b_new;
    t2->snap.nibble_a      = src->nibble_a;
    t2->snap.nibble_b      = src->nibble_b;
    t2->snap.rc_a          = src->rc_a;
    t2->snap.rc_b          = src->rc_b;
    t2->snap.redun_sig_c   = src->redun_sig_c;
    t2->snap.sig_1411      = src->sig_1411;
    t2->snap.sig_1411_new  = src->sig_1411_new;
    t2->snap.sig_1240      = src->sig_1240;
    t2->snap.power_mode    = src->power_mode;
    t2->snap.porte_shadow  = src->porte_shadow;

    t2->snap.escl_rx_b0    = src->escl_rx_b0;
    t2->snap.escl_rx_b1    = src->escl_rx_b1;
    t2->snap.escl_rx_new   = src->escl_rx_new;
    t2->snap.can_12b5      = src->can_12b5;
    t2->snap.can_12b6      = src->can_12b6;
    t2->snap.can_12b5_new  = src->can_12b5_new;
}

/**
 * @brief Task 2 ASIL safety monitor: walking RAM march over 0x7A04..0x7A9F,
 *        8-check plausibility suite, PORTE.6 hardware gate, and CAN TX output
 *        gating for ESCL (0x7C:1AFA) and PATS (0x7C:13B6/2832/13C2).
 *
 * Original symbol: safety_task2_main @ 0x7600DA [D8:80DA] [CONFIRMED]
 * Calling convention: CALL 0x80DA, 0xD8 -> RTC
 *
 * Note: Ghidra inverted all three BRSET branches (`if ((~x & 1) == 0)` with
 *       swapped bodies). The branches below match the exact BRSET/BSET/BCLR
 *       instructions in disasm/pages/page_D8.asm lines 192..348.
 */
void safety_task2_main(void)
{
    volatile task2_safety_ram_t *t2 = g_t2_ram;
    uint8_t escl_tx_frame[8];
    uint8_t pats_tx_frame[5];

    /* --- Checkpoint 3: Walking 0xAAAA/0x5555 RAM march over 0x7A04..0x7A9F --- */
    os_trace_start(TASK2_TRACE_IDX, 3u);

    if ((t2->march_fault == 0u) && (t2->march_cursor < TASK2_MARCH_END_ADDR)) {
        /* PC-relative indirect [0x7A02] writes 0xAAAA, 0x5555, restores word [CONFIRMED] */
        volatile uint16_t *cell = BCM_RAM_PTR(uint16_t, t2->march_cursor);
        uint16_t saved = *cell;
        t2->march_saved_word = saved;
        *cell = TASK2_MARCH_PAT_A;
        *cell = TASK2_MARCH_PAT_B;
        *cell = saved;
        t2->march_cursor += 2u;
    } else {
        t2->march_cursor = TASK2_MARCH_START_ADDR;
    }

    if ((t2->march_fault & 0x01u) != 0u) {
        g_safety_reset_3803 |= RAM_3803_MARCH_FAULT_BIT; /* Triggers COP reset in EB:96DA */
    } else {
        g_safety_reset_3803 &= ~RAM_3803_MARCH_FAULT_BIT;
    }

    os_trace_end(TASK2_TRACE_IDX, 3u);

    /* --- Checkpoint 4: Run 8 safety plausibility checks -> 0x7A04 & 0x37FC.0 --- */
    os_trace_start(TASK2_TRACE_IDX, 4u);

    safety_task2_run_checks(&t2->checks_all_ok);
    if ((t2->checks_all_ok & 0x01u) != 0u) {
        g_safety_status_37FC |= RAM_37FC_CHECKS_OK_BIT;
    } else {
        g_safety_status_37FC &= ~RAM_37FC_CHECKS_OK_BIT;
    }

    os_trace_end(TASK2_TRACE_IDX, 4u);

    /* Consume RX-freshness handshake flags for 0x7A07 and 0x7A0A [CONFIRMED] */
    safety_task2_fn_D8_8843();

    /* --- Checkpoints 5/6: Gate ESCL CAN TX frame (SIGCFG 0x7C:1AFA -> 0x271C) --- */
    uint8_t porte6_now = ((REG_PORTE & PORTE_SAFETY_GATE_BIT) != 0u) ? 1u : 0u;

    if ((t2->checks_all_ok == 1u) && (porte6_now == t2->prev_porte6_pin)) {
        os_trace_start(TASK2_TRACE_IDX, 5u);
        for (uint8_t i = 0u; i < 8u; i++) {
            escl_tx_frame[i] = g_escl_tx_buf_137C[7u - i]; /* 0x1383..0x137C [CONFIRMED] */
        }
        fast_sm_E9_AD66(0u, 8u, escl_tx_frame, SIGCFG_GPAGE, SIGCFG_DESC_ESCL_PAYLOAD);
        os_trace_end(TASK2_TRACE_IDX, 5u);
    } else {
        os_trace_start(TASK2_TRACE_IDX, 6u);
        for (uint8_t i = 0u; i < 8u; i++) {
            escl_tx_frame[i] = 0u;
        }
        fast_sm_E9_AD66(0u, 8u, escl_tx_frame, SIGCFG_GPAGE, SIGCFG_DESC_ESCL_PAYLOAD);
        os_trace_end(TASK2_TRACE_IDX, 6u);
    }

    /* --- Checkpoints 7/8: Gate PORTE.6 hardware output & mirror 0x14AA.6 --- */
    if (((t2->snap.porte_shadow & PORTE_SAFETY_GATE_BIT) != 0u) &&
        (t2->checks_all_ok == 0u)) {
        /* Safety checks failed while Task 1 requested PORTE.6 high: force PORTE.6 low */
        os_trace_start(TASK2_TRACE_IDX, 7u);
        REG_PORTE = t2->snap.porte_shadow & ~PORTE_SAFETY_GATE_BIT;
        t2->porte6_gate = 0u;
        g_safety_flags_14AA |= RAM_14AA_PORTE6_BLOCK_BIT;
        os_trace_end(TASK2_TRACE_IDX, 7u);
    } else {
        os_trace_start(TASK2_TRACE_IDX, 8u);
        REG_PORTE = t2->snap.porte_shadow;
        t2->porte6_gate = ((t2->snap.porte_shadow & PORTE_SAFETY_GATE_BIT) != 0u) ? 1u : 0u;
        g_safety_flags_14AA &= ~RAM_14AA_PORTE6_BLOCK_BIT;
        os_trace_end(TASK2_TRACE_IDX, 8u);
    }

    /* Evaluate PATS gate state machine & update 0x14AA.7 + 0x142C:0F gate [CONFIRMED] */
    safety_task2_fn_D8_8862(&t2->pats_subfault);
    if ((t2->pats_subfault & 0x01u) != 0u) {
        g_safety_flags_14AA |= RAM_14AA_PATS_FAULT_BIT;
    } else {
        g_safety_flags_14AA &= ~RAM_14AA_PATS_FAULT_BIT;
    }

    safety_task2_fn_D8_8871(t2->checks_all_ok);

    /* --- Checkpoint 9: Secondary safety sub-check when PORTE.6 gate is active --- */
    if (t2->porte6_gate == 1u) {
        os_trace_start(TASK2_TRACE_IDX, 9u);
        safety_task2_fn_D8_8852(&t2->subchk_a, &t2->subchk_b);
        t2->pats_subgate =
            ((t2->subchk_a == 0u) || (t2->subchk_b == 0u)) ? 1u : 0u;
        os_trace_end(TASK2_TRACE_IDX, 9u);
    }

    t2->prev_porte6_gate = t2->porte6_gate;

    /* --- Checkpoints 10/11: Gate PATS CAN TX (0x7C:13B6, 0x7C:2832, 0x7C:13C2) --- */
    if ((t2->pats_subfault == 1u) || (t2->pats_subgate == 1u)) {
        os_trace_start(TASK2_TRACE_IDX, 10u);
        for (uint8_t i = 0u; i < 5u; i++) {
            pats_tx_frame[i] = 0u;
        }
        fast_fn_E9_ACAB(0u, SIGCFG_GPAGE, SIGCFG_DESC_PATS_STAT_A);
        fast_fn_E9_ACAB(0u, SIGCFG_GPAGE, SIGCFG_DESC_PATS_STAT_B);
        os_trace_end(TASK2_TRACE_IDX, 10u);
    } else {
        os_trace_start(TASK2_TRACE_IDX, 11u);
        for (uint8_t i = 0u; i < 5u; i++) {
            pats_tx_frame[i] = g_pats_tx_buf_13B2[4u - i]; /* 0x13B6..0x13B2 [CONFIRMED] */
        }
        fast_fn_E9_ACAB(g_pats_tx_stat_13B7, SIGCFG_GPAGE, SIGCFG_DESC_PATS_STAT_A);
        fast_fn_E9_ACAB(g_pats_tx_stat_13B7, SIGCFG_GPAGE, SIGCFG_DESC_PATS_STAT_B);
        os_trace_end(TASK2_TRACE_IDX, 11u);
    }

    fast_sm_E9_AD66(0u, 5u, pats_tx_frame, SIGCFG_GPAGE, SIGCFG_DESC_PATS_PAYLOAD);

    /* Latch actual PORTE.6 pin level for next Task 2 cycle loopback comparison */
    t2->prev_porte6_pin = ((REG_PORTE & PORTE_SAFETY_GATE_BIT) != 0u) ? 1u : 0u;
}

/**
 * @brief Runs all 8 ASIL safety plausibility checks (0x7A2B..0x7A32) and writes
 *        1 to *out_all_ok iff every check passes.
 *
 * Original symbol: safety_task2_run_checks @ 0x760753 [D8:8753] [CONFIRMED]
 * Calling convention: D = out_all_ok; CALL 0x8753, 0xD8 -> RTC
 *
 * Note: Ghidra collapsed 0x7A2B..0x7A32 into local stack variables and
 *       mw_fd_tbl_FD_BA26; reconstructed directly from page_D8.asm lines 1079..1169.
 */
void safety_task2_run_checks(volatile uint8_t *out_all_ok)
{
    volatile task2_safety_ram_t *t2 = g_t2_ram;

    t2->chk_fresh_a = safety_task2_acc_D8_80A7();
    t2->chk_fresh_b = safety_task2_acc_D8_80B8();
    t2->chk_vote_a  = t2->snap.redun_sig_a;
    t2->chk_vote_b  = t2->snap.redun_sig_c;
    t2->chk_vote_c  = t2->snap.sig_1240;

    for (uint8_t i = 0u; i < 8u; i++) {
        t2->chk_res[i] = 0u;
    }

    /* 3-sample consistency votes on redundant input signals */
    safety_task2_chk_vote_a(t2->chk_fresh_a, &t2->chk_vote_a);
    safety_task2_chk_vote_b(t2->chk_fresh_b, &t2->chk_vote_b);
    safety_task2_chk_vote_c(&t2->chk_vote_c);

    /* Check 0 (0x7A2B): CAN signal 0x7A0B == 2 || 3 [CONFIRMED] */
    safety_task2_fn_D8_845A(&t2->chk_res[0]);

    /* Checks 1 & 2 (0x7A2C, 0x7A2D): Redundant vehicle speed range checks (<= 70) [CONFIRMED] */
    safety_task2_chk_range_a(t2->chk_vote_a, &t2->chk_res[1]);
    safety_task2_chk_range_b(t2->chk_vote_b, &t2->chk_res[2]);

    /* Checks 3 & 4 (0x7A2E, 0x7A2F): 4-bit nibble complement checks [CONFIRMED] */
    safety_task2_chk_nibble_a(t2->chk_fresh_a, t2->chk_vote_a, &t2->chk_res[3]);
    safety_task2_chk_nibble_b(t2->chk_fresh_b, t2->chk_vote_b, &t2->chk_res[4]);

    /* Checks 5 & 6 (0x7A30, 0x7A31): Mod-16 rolling counter checks [CONFIRMED] */
    safety_task2_chk_rc_a(t2->chk_fresh_a, &t2->chk_res[5]);
    safety_task2_chk_rc_b(t2->chk_fresh_b, &t2->chk_res[6]);

    /* Check 7 (0x7A32): State check on 0x7A18 & voted 0x7A2A [CONFIRMED] */
    safety_task2_sm_D8_8B86(t2->chk_vote_c, &t2->chk_res[7]);

    /* Aggregate all 8 checks (CPS skip idiom in D8:8810..883E) [CONFIRMED] */
    uint8_t all_ok = 1u;
    for (uint8_t i = 0u; i < 8u; i++) {
        if (t2->chk_res[i] == 0u) {
            all_ok = 0u;
            break;
        }
    }
    *out_all_ok = all_ok;
}

/**
 * @brief Consumes and latches the Task 2 CAN RX freshness handshake flags
 *        0x7A07 (-> 0x7A33) and 0x7A0A (-> 0x7A34).
 *
 * Original symbol: safety_task2_fn_D8_8843 @ 0x760843 [D8:8843] [CONFIRMED]
 * Calling convention: CALL 0x8843, 0xD8 -> RTC
 *
 * Note: Ghidra hallucinated `PPAGE = 0x4e` and `mw_fd_fn_FD_BA34`; verified
 *       against disasm/pages/page_D8.asm lines 1180..1184.
 */
void safety_task2_fn_D8_8843(void)
{
    volatile task2_safety_ram_t *t2 = g_t2_ram;

    t2->rx1_fresh = safety_task2_acc_D8_8085();
    t2->rx2_fresh = safety_task2_acc_D8_8096();
}

/**
 * @brief Runs the two Task 2 secondary safety sub-checks (D8:83A3 and D8:8363)
 *        when PORTE.6 gate is active.
 *
 * Original symbol: safety_task2_fn_D8_8852 @ 0x760852 [D8:8852] [CONFIRMED]
 * Calling convention: D = out_a, [SP+3..4] = out_b; CALL 0x8852, 0xD8 -> RTC
 *
 * Note: Ghidra dropped arguments and hallucinated `PPAGE = local_2`; verified
 *       against disasm/pages/page_D8.asm lines 1195..1201.
 */
void safety_task2_fn_D8_8852(volatile uint8_t *out_a, volatile uint8_t *out_b)
{
    safety_task2_fn_D8_83A3(out_b);
    safety_task2_fn_D8_8363(out_a);
}

/**
 * @brief Invokes the Task 2 PATS/RX fault state machine (D8:8C17) using the
 *        latched RX freshness flags 0x7A33 and 0x7A34.
 *
 * Original symbol: safety_task2_fn_D8_8862 @ 0x760862 [D8:8862] [CONFIRMED]
 * Calling convention: D = out_fault; CALL 0x8862, 0xD8 -> RTC
 */
void safety_task2_fn_D8_8862(volatile uint8_t *out_fault)
{
    volatile task2_safety_ram_t *t2 = g_t2_ram;

    safety_task2_sm_D8_8C17(t2->rx2_fresh, t2->rx1_fresh, out_fault);
}

/**
 * @brief Wrapper forwarding the combined safety plausibility flag (0x7A04) to
 *        the 0x142C:0F safety output gate state machine (D8:8D56).
 *
 * Original symbol: safety_task2_fn_D8_8871 @ 0x760871 [D8:8871] [CONFIRMED]
 * Calling convention: B = safety_checks_ok; CALL 0x8871, 0xD8 -> RTC
 *
 * Note: Ghidra missed the register B parameter and hallucinated `PPAGE = 0x75`;
 *       verified against disasm/pages/page_D8.asm lines 349..350 & 1229..1230.
 */
void safety_task2_fn_D8_8871(uint8_t safety_checks_ok)
{
    safety_task2_gate_142c(safety_checks_ok);
}

/**
 * @brief Writes a bitfield signal value into a Volcano CAN TX buffer described
 *        by an 11-byte SIGCFG descriptor in GPAGE=0x7C and sets its TX flags.
 *
 * Original symbol: fast_fn_E9_ACAB @ 0x7A6CAB [E9:ACAB] [CONFIRMED]
 * Calling convention: B = value, stack = [gpage (1B), desc_off (2B)];
 *                     CALL 0xACAB, 0xE9 -> RTC
 *
 * Verified against disasm/pages/page_E9.asm lines 5692..5742 and BV6N-14C403-BA.
 */
void fast_fn_E9_ACAB(uint8_t value, uint8_t sigcfg_gpage, uint16_t sigcfg_off)
{
    uint8_t desc_flags = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flags));
    if ((desc_flags & SIGCFG_FLAG_ENABLED) == 0u) {
        return;
    }

    uint8_t bit_shift = cpu_gread8(sigcfg_gpage,
                                   sigcfg_off + offsetof(sigcfg_tx_desc_t, bit_shift));
    uint8_t shifted   = value << bit_shift;
    uint8_t bit_mask  = cpu_gread8(sigcfg_gpage,
                                   sigcfg_off + offsetof(sigcfg_tx_desc_t, bit_mask));

    volatile uint8_t *tx_buf = BCM_RAM_PTR(
        uint8_t, cpu_gread16(sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, buf_ptr)));
    uint8_t cleared = *tx_buf & ~bit_mask;
    *tx_buf = cleared;
    *tx_buf = cleared | (shifted & bit_mask);

    volatile uint8_t *flag0 = BCM_RAM_PTR(
        uint8_t, cpu_gread16(sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, flag0_ptr)));
    uint8_t flag0_mask = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flag0_mask));
    *flag0 |= flag0_mask;

    volatile uint8_t *flag1 = BCM_RAM_PTR(
        uint8_t, cpu_gread16(sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, flag1_ptr)));
    uint8_t flag1_mask = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flag1_mask));
    *flag1 |= flag1_mask;
}

/**
 * @brief Copies 1..8 bytes from a caller payload buffer into a Volcano CAN TX
 *        buffer described by an 11-byte SIGCFG descriptor in GPAGE=0x7C and sets
 *        both TX notification flags.
 *
 * Original symbol: fast_sm_E9_AD66 @ 0x7A6D66 [E9:AD66] [CONFIRMED]
 * Calling convention: B = byte_offset, stack = [len (1B), src (2B), gpage (1B),
 *                     desc_off (2B)]; CALL 0xAD66, 0xE9 -> RTC
 *
 * Note: In assembly, cw_switch_tab8_u8_rel (0x7FDDCE) implements an unrolled
 *       reverse-order copy (`dst[len-1..0] = src[len-1..0]`) for len in 1..8.
 *       Verified against disasm/pages/page_E9.asm lines 5804..5886.
 */
void fast_sm_E9_AD66(uint8_t byte_offset, uint8_t len, const uint8_t *src,
                     uint8_t sigcfg_gpage, uint16_t sigcfg_off)
{
    uint8_t desc_flags = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flags));
    if ((desc_flags & SIGCFG_FLAG_ENABLED) == 0u) {
        return;
    }

    uint16_t base_addr = cpu_gread16(
        sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, buf_ptr));
    volatile uint8_t *dst = BCM_RAM_PTR(uint8_t, base_addr + byte_offset);

    if ((len >= 1u) && (len <= 8u)) {
        for (uint8_t i = len; i > 0u; i--) {
            dst[i - 1u] = src[i - 1u];
        }
    }

    volatile uint8_t *flag0 = BCM_RAM_PTR(
        uint8_t, cpu_gread16(sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, flag0_ptr)));
    uint8_t flag0_mask = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flag0_mask));
    *flag0 |= flag0_mask;

    volatile uint8_t *flag1 = BCM_RAM_PTR(
        uint8_t, cpu_gread16(sigcfg_gpage, sigcfg_off + offsetof(sigcfg_tx_desc_t, flag1_ptr)));
    uint8_t flag1_mask = cpu_gread8(sigcfg_gpage,
                                    sigcfg_off + offsetof(sigcfg_tx_desc_t, flag1_mask));
    *flag1 |= flag1_mask;
}
