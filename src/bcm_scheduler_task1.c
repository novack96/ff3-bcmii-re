/**
 * @file bcm_scheduler_task1.c
 * @brief Reverse-engineered OSEK Task 1 body, main ECU lifecycle & 11-slot
 *        time-slice scheduler, CPU idle-load sampler, Task 1 BIST dispatcher,
 *        execution trace hooks, fault ring-buffer logger, and periodic HAL
 *        slot dispatchers for Ford Focus MK3 (MY2012) BCMii (BV6N-14C094-AS).
 *
 * Covers all 14 functions in disasm/decompiled_backbone/group2_task1_sched_bist.c,
 * cross-checked directly against disasm/pages/page_D6.asm, page_D7.asm,
 * page_E8.asm, and page_EA.asm (including raw-byte decoding of Ghidra-missed
 * task bodies and jump-table switch blocks):
 *   1. os_idle_hook           @ 0x7592BE [D6:92BE]  (CONFIRMED)
 *   2. task1_extended_10ms    @ 0x7592C3 [D6:92C3]  (CONFIRMED — decoded from .byte)
 *   3. sched_main_timeslice   @ 0x758C59 [D6:8C59]  (CONFIRMED — switch @ 0x758C66 decoded)
 *   4. bist_task1_dispatcher  @ 0x75A165 [D6:A165]  (CONFIRMED — switch @ 0x75A17C decoded)
 *   5. task1_snapshot_out     @ 0x7AA05C [EA:A05C]  (CONFIRMED — recovered from page_EA.asm)
 *   6. sys_d6_fn_D6_8F11      @ 0x758F11 [D6:8F11]  (CONFIRMED mechanics / INFERRED CPU load role)
 *   7. sys_d6_sm_D6_9096      @ 0x759096 [D6:9096]  (CONFIRMED — switch @ 0x7590AD decoded)
 *   8. set_ram4568_D6_A15B    @ 0x75A15B [D6:A15B]  (CONFIRMED)
 *   9. os_trace_start         @ 0x75BB69 [D6:BB69]  (CONFIRMED)
 *  10. os_trace_end           @ 0x75BBD8 [D6:BBD8]  (CONFIRMED)
 *  11. diag_fault_log_report  @ 0x75FF36 [D7:BF36]  (CONFIRMED)
 *  12. sched_hal_slot_0       @ 0x7A2F7E [E8:AF7E]  (CONFIRMED)
 *  13. sched_hal_slot_1       @ 0x7A3035 [E8:B035]  (CONFIRMED)
 *  14. sched_hal_slot_2       @ 0x7A3063 [E8:B063]  (CONFIRMED)
 *
 * Memory map note:
 *   Under Reset_Entry MMCCTL1 = 0x0F (RAMHM=1, ROMHM=1), local 0x4000..0x7FFF
 *   maps to internal RAM (0x0FC000..0x0FFFFF), NOT Flash PPAGE 0xFD. Ghidra's
 *   DAT_7fxxxx / in_RAM_007fxxxx labels refer to those internal RAM locations.
 */

#include "bcm_fixed_upper.h"

/* ========================================================================== */
/* Named Constants & Data Structures                                          */
/* ========================================================================== */

#define TASK1_EVENT_10MS             0x01u
#define TASK1_ALARM_TASK2_ID         1u
#define TASK1_IPC_RESOURCE_ID        1u
#define TASK1_STACK_MONITOR_ID       BCM_RAM_PTR(uint8_t, 0x7144u)

#define SCHED_LIFECYCLE_INIT_WAIT    0u
#define SCHED_LIFECYCLE_ACTIVE       1u
#define SCHED_LIFECYCLE_WAKE_WARMUP  2u
#define SCHED_LIFECYCLE_SLEEP        3u
#define SCHED_LIFECYCLE_FAULT_HOLD   4u
#define SCHED_LIFECYCLE_SLEEP_EXIT   5u
#define SCHED_LIFECYCLE_MAX          5u
#define SCHED_WARMUP_TICKS           8u
#define SCHED_STATE_TICK_CAP         0xFAu

#define ECU_POWER_MODE_0             0u
#define ECU_POWER_MODE_1             1u
#define ECU_POWER_MODE_2             2u
#define ECU_POWER_MODE_3             3u
#define ECU_POWER_MODE_4             4u

#define CPU_LOAD_WINDOW_SAMPLES      20u  /* 20 * 10 ms = 200 ms measurement window */

#define SCHED_TIMESLICE_SLOT_COUNT   11u
#define SCHED_SLOT_STATE_RUN         0u
#define SCHED_SLOT_STATE_SUSPENDED   1u
#define SCHED_SLOT_STATE_ONESHOT     2u
#define SCHED_SLOT_STATE_PAUSED      3u
#define SCHED_SLOT_STATE_DISABLED    4u

#define BIST_STEP_COUNT              5u
#define BIST_TOKEN_CPU_ALU_OK        0x3Au
#define BIST_TOKEN_STEP1_OK          0x5Du
#define BIST_TOKEN_STEP2_OK          0x61u
#define BIST_TOKEN_STEP3_OK          0x64u
#define BIST_TOKEN_STEP4_OK          0xEDu

#define BIST_FAULT_CPU_ALU           0x01u
#define BIST_FAULT_STEP1             0x02u
#define BIST_FAULT_STEP2             0x04u
#define BIST_FAULT_STEP3             0x08u
#define BIST_FAULT_STEP4             0x10u
#define BIST_FAULT_INVALID_STEP      0x20u

#define OS_TRACE_TASK_SLOTS          2u
#define OS_TRACE_MAX_DEPTH           25u
#define OS_TRACE_ERR_OVERFLOW        0u
#define OS_TRACE_ERR_MISMATCH        1u
#define OS_TRACE_ERR_UNDERFLOW       2u

#define FAULT_LOG_RING_SIZE          16u
#define FAULT_CODE_SCHED_BAD_STATE   0x0100u

#define HAL_SLOT0_COUNT              5u
#define HAL_SLOT0_MODE_TRIGGER       1u
#define HAL_SLOT0_MODE_PERIODIC      2u
#define HAL_SLOT0_MODE_LIMIT_HIT     3u

#define HAL_BATT_STAT_OK_BIT         0x01u
#define HAL_BATT_STAT_SLOT1_REQ      0x02u
#define HAL_BATT_STAT_SLOT2_REQ      0x04u
#define HAL_BATT_STAT_CLEAR_MASK     0x07u
#define HAL_ADC_READY_BIT            0x08u

/* sched_timeslice_slot_t, os_trace_slot_t, hal_slot_state_t, and hal_slot_desc_t
 * are defined in bcm_structs.h */

/* ========================================================================== */
/* External RAM Globals (local 0x1000..0x7FFF -> internal RAM under MMCCTL1)  */
/* ========================================================================== */

/* Power mode, lifecycle scheduler & CPU idle-load measurement (0x4507..0x451F, 0x36AC..0x36B5) */
extern volatile uint8_t  g_power_mode_0off_9crank; /* 0x1310 (CONFIRMED: PowerMode_0Off_9Crank) */
extern volatile uint8_t  g_ecu_power_mode;         /* 0x36AB (INFERRED: ECU scheduler power mode 0..4) */
#define g_sched_ctx                BCM_RAM_PTR(sched_lifecycle_ctx_t, 0x4507u)
extern volatile uint32_t g_idle_window_min;        /* 0x36AC..0x36AF (CONFIRMED: min 200 ms sum) */
extern volatile uint32_t g_idle_ema_min;           /* 0x36B0..0x36B3 (CONFIRMED: min EMA post-warmup) */
extern volatile uint16_t g_idle_ema_warmup_cnt;    /* 0x36B4..0x36B5 (CONFIRMED: warmup countdown) */

/* 11-slot time-slice task table (0x36B6..0x3702) */
extern volatile sched_timeslice_slot_t g_sched_timeslice_slots[SCHED_TIMESLICE_SLOT_COUNT];

/* BIST state & fault bitmask (0x4567..0x4568) */
#define g_bist_ctx                 BCM_RAM_PTR(bist_ctx_t, 0x4567u)

/* Task 0/1 nested trace ring/stack table (0x4577..0x45EA) */
extern volatile os_trace_slot_t g_os_trace_slots[OS_TRACE_TASK_SLOTS];

/* Fault log ring buffer (0x36A7, 0x44DA..0x44FD) */
extern volatile uint16_t g_fault_log_head;         /* 0x36A7 (CONFIRMED: ring index 0..15) */
#define g_fault_log                BCM_RAM_PTR(fault_log_ring_t, 0x44DAu)

/* Task 1 -> Task 2 IPC snapshot buffers (0x599E..0x59CF, 0x59E9) */
extern volatile uint8_t  g_ipc_tx_buf_599E[25];    /* 0x599E..0x59B6 (CONFIRMED: Task 2 readable snapshot) */
extern volatile uint8_t  g_ipc_src_buf_59B8[24];   /* 0x59B8..0x59CF (CONFIRMED: Task 1 staging signals) */
extern volatile uint8_t  g_ipc_src_flag_59E9;      /* 0x59E9 (CONFIRMED: copied to 0x59B6) */

/* Periodic HAL slot 0..2 state (0x4405..0x4414, 0x59EF) */
extern hal_slot_desc_t * volatile g_hal_slot0_ptrs[HAL_SLOT0_COUNT]; /* 0x4405..0x440E */
extern volatile uint8_t  g_hal_slot0_idx;          /* 0x4411 (CONFIRMED: loop index 0..4) */
extern hal_slot_desc_t * volatile g_hal_slot0_cur; /* 0x4412..0x4413 (CONFIRMED: active desc ptr) */
extern volatile uint8_t  g_hal_batt_status_flags;  /* 0x4414 (INFERRED: battery/HAL status bits) */
extern volatile uint8_t  g_hal_batt_active_flag;   /* 0x59EF (UNKNOWN: latched on slot1/slot2 transitions) */

/* ========================================================================== */
/* External Callees (declared; defined in other pages / modules)              */
/* ========================================================================== */

/* Task 1 hooks & lifecycle helpers (PPAGE 0xD6 / 0xD7 / 0xEB / 0xE2 / 0xD4) */
extern void    sched_pre_tick_hook(uint16_t task_id);     /* 0x759DCA [D6:9DCA] */
extern void    sched_post_tick_hook(uint16_t task_id);    /* 0x759E0E [D6:9E0E] */
extern void    sched_task1_wdg_check(void);               /* 0x75B8A5 [D6:B8A5] */
extern void    os_stack_mon_enter(volatile uint8_t *saved_ccr);       /* 0x75FF9F [D7:BF9F] */
extern void    os_stack_mon_exit(const volatile uint8_t *saved_ccr);  /* 0x75FFB1 [D7:BFB1] */
extern void    sys_d6_fn_D6_BCCF(uint16_t err_code,
                                 uint16_t marker_id,
                                 uint16_t task_id);       /* 0x75BCCF [D6:BCCF] */

extern uint8_t sys_d6_fn_D6_8F07(void);                   /* 0x758F07 [D6:8F07] */
extern void    sys_d6_fn_D6_8EAD(void);                   /* 0x758EAD [D6:8EAD] */
extern void    thunk_D6_8C4A_to_EB_BDA4(void);            /* 0x758C4A [D6:8C4A] -> EB:BDA4 (sleep) */
extern void    thunk_D6_8C4F_to_EB_BDCD(void);            /* 0x758C4F [D6:8C4F] -> EB:BDCD (wakeup) */
extern void    thunk_D6_8C54_to_EB_B617(void);            /* 0x758C54 [D6:8C54] -> EB:B617 */
extern void    thunk_D6_8F02_to_D6_8FC7(void);            /* 0x758F02 [D6:8F02] -> D6:8FC7 (reset CPU load) */

extern uint8_t get_ram44FE_D7_BFCB(void);                 /* 0x75FFCB [D7:BFCB] */
extern void    set_ram44FE_D7_BFC6(void);                 /* 0x75FFC6 [D7:BFC6] */
extern void    set_ram44FE_D7_BFD6(void);                 /* 0x75FFD6 [D7:BFD6] */
extern uint8_t rmw_ram14EC_D7_BFDB(void);                 /* 0x75FFDB [D7:BFDB] */

extern void    set_ram14F0_EB_964A(void);                 /* 0x7AD64A [EB:964A] */
extern uint8_t hal_eb_fn_EB_965A(void);                   /* 0x7AD65A [EB:965A] */
extern uint8_t hal_eb_fn_EB_96DA(void);                   /* 0x7AD6DA [EB:96DA] */

/* BIST self-test steps */
extern void    set_ram4568_E2_BFFC(void);                 /* 0x78BFFC [E2:BFFC] (clears g_bist_fault_mask) */
extern uint8_t bist_cpu_alu_test(void);                   /* 0x75A1CA [D6:A1CA] (expects 0x3A) */
extern uint8_t sys_d6_fn_D6_A625(void);                   /* 0x75A625 [D6:A625] (expects 0x5D) */
extern uint8_t sys_d6_fn_D6_AA58(void);                   /* 0x75AA58 [D6:AA58] (expects 0x61) */
extern uint8_t sys_d6_fn_D6_B09A(void);                   /* 0x75B09A [D6:B09A] (expects 0x64) */
extern uint8_t sys_d4_fn_D4_8000(void);                   /* 0x750000 [D4:8000] (expects 0xED) */

/* HAL slot 1 & 2 helpers (PPAGE 0xE8) */
extern uint8_t hal_e8_fn_E8_9FC2(void);                   /* 0x7A1FC2 [E8:9FC2] */
extern void    hal_e8_fn_E8_B07C(void);                   /* 0x7A307C [E8:B07C] (BattVolt ADC monitor) */
extern void    hal_e8_fn_E8_B128(void);                   /* 0x7A3128 [E8:B128] (clear 0x1197/0x119E bits) */
extern void    hal_e8_fn_E8_A287(uint8_t flag);           /* 0x7A2287 [E8:A287] */
extern void    hal_e8_fn_E8_B0EC(void);                   /* 0x7A30EC [E8:B0EC] (set 0x1197/0x119E bits) */

/* Forward declarations within this translation unit */
void os_idle_hook(void);
void task1_extended_10ms(void);
void sched_main_timeslice(void);
void bist_task1_dispatcher(void);
void task1_snapshot_out(void);
void sys_d6_fn_D6_8F11(void);
void sys_d6_sm_D6_9096(void);
void set_ram4568_D6_A15B(uint8_t fault_mask);
void os_trace_start(uint16_t task_id, uint16_t marker_id);
void os_trace_end(uint16_t task_id, uint16_t marker_id);
void diag_fault_log_report(uint16_t fault_code);
void sched_hal_slot_0(void);
void sched_hal_slot_1(void);
void sched_hal_slot_2(void);

/* ========================================================================== */
/* 1. OSEK Idle Hook & Task 1 Main Loop                                       */
/* ========================================================================== */

/**
 * @brief Idle-loop callback invoked from StartOS() (FF:D7F2 -> D6:92BE).
 *        Increments the 16-bit idle iteration counter sampled every 10 ms by
 *        sys_d6_fn_D6_8F11() for CPU load estimation.
 *
 * Original symbol: os_idle_hook (FUN_7592be) @ 0x7592BE [D6:92BE]
 * Status: CONFIRMED (page_D6.asm L3900..3901: INCW 0x451E; RTC)
 */
void os_idle_hook(void)
{
    g_sched_ctx->cpu_idle_cnt++;
}

/**
 * @brief OSEK Task 1 body (Extended autostart task, priority 1, dedicated stack
 *        0x6E41..0x7142). Waits on 10 ms alarm event (Alarm 0 -> Event 0x01),
 *        triggers Task 2 via Alarm 1, snapshots shared IPC state under
 *        Resource 1, executes the ECU lifecycle & time-slice scheduler, runs
 *        one periodic BIST step under the stack/runtime monitor, and feeds
 *        the end-of-cycle watchdog check.
 *
 * Original symbol: task1_extended_10ms @ 0x7592C3 [D6:92C3]
 * Status: CONFIRMED (reconstructed directly from raw .byte instructions in
 *         page_D6.asm L3902..3994; Ghidra left unanalyzed because entry is
 *         only referenced by osTaskEntryTable @ 0xFF:CC16).
 * Note:   At 0x7592DC..0x7592E2, `LDAB #1; PSHB; CLRA; PSHD; LSLB; JSR 0xD291`
 *         passes SetRelAlarm(alarm_id=1, increment=1, cycle=2).
 */
void task1_extended_10ms(void)
{
    for (;;) {
        (void)WaitEvent(TASK1_EVENT_10MS);
        (void)ClearEvent(TASK1_EVENT_10MS);

        os_trace_start(0u, 0u);
        sched_pre_tick_hook(0u);

        (void)SetRelAlarm(TASK1_ALARM_TASK2_ID, 1u, 2u);

        (void)GetResource(TASK1_IPC_RESOURCE_ID);
        task1_snapshot_out();
        (void)ReleaseResource(TASK1_IPC_RESOURCE_ID);

        sched_main_timeslice();

        os_stack_mon_enter(TASK1_STACK_MONITOR_ID);
        bist_task1_dispatcher();
        os_stack_mon_exit(TASK1_STACK_MONITOR_ID);

        sched_post_tick_hook(0u);
        os_trace_end(0u, 0u);

        sched_task1_wdg_check();
    }
}

/* ========================================================================== */
/* 2. Task 1 ECU Lifecycle State Machine & Scheduler Dispatch                 */
/* ========================================================================== */

/**
 * @brief Task 1 main ECU lifecycle state machine (states 0..5 in 0x4508) and
 *        11-slot time-slice / CPU-load dispatcher.
 *
 * Original symbol: sched_main_timeslice (FUN_758c59) @ 0x758C59 [D6:8C59]
 * Status: CONFIRMED (switch table at 0x758C66 [cnt=6, def=0xD8->8D40, cases
 *         0x06/0x1D/0x4C/0x71/0xA3/0xB8] decoded from page_D6.asm L2627..2841;
 *         Ghidra's decompilation misread inline table byte 0x06 as JMP 0xD806).
 *
 * Lifecycle states (CONFIRMED control flow; INFERRED domain labels):
 *   - 0 (INIT_WAIT): Polls D6:8F07(); sleeps via EB:BDA4 until ready, then runs
 *     D6:8EAD() (mw/com/app init), sets power_mode=1, moves to state 2.
 *   - 1 (ACTIVE): Maintains power_mode=0. If 0x44FE bit 0 is set, clears it,
 *     runs EB:96DA(), enters power_mode=3 + sleep (EB:BDA4), moves to state 3;
 *     otherwise tail-calls EB:BDA4 and returns immediately.
 *   - 2 (WAKE_WARMUP): Holds power_mode=1 for 8 ticks (0x4509 < 8), then drops
 *     back to state 1 (ACTIVE).
 *   - 3 (SLEEP): Polls D7:BFDB() (0x44FE bit 1 wakeup). On wakeup, calls
 *     EB:BDCD() (power_wakeup_reinit), clears bit 1, sets power_mode=1, moves
 *     to state 2; else holds power_mode=3 and polls EB:B617().
 *   - 4 (FAULT_HOLD): Calls EB:964A() once and holds power_mode=2.
 *   - 5 (SLEEP_EXIT): Polls EB:965A(); transitions to state 4 or resets CPU
 *     load stats (D6:8F02) and returns to state 1 with power_mode=0.
 */
void sched_main_timeslice(void)
{
    volatile sched_lifecycle_ctx_t *sched = g_sched_ctx;
    bool run_timeslice_slots = true;

    switch (sched->lifecycle_state) {
    case SCHED_LIFECYCLE_INIT_WAIT:
        if (sys_d6_fn_D6_8F07() == 0u) {
            thunk_D6_8C4A_to_EB_BDA4();
            return;
        }
        sys_d6_fn_D6_8EAD();
        g_ecu_power_mode = ECU_POWER_MODE_1;
        sched->lifecycle_state = SCHED_LIFECYCLE_WAKE_WARMUP;
        run_timeslice_slots = false;
        break;

    case SCHED_LIFECYCLE_ACTIVE:
        if (sched->state_entered == 0u) {
            sched->state_entered = 1u;
            sched->state_ticks = 0u;
        }
        g_ecu_power_mode = ECU_POWER_MODE_0;
        if (get_ram44FE_D7_BFCB() == 0u) {
            thunk_D6_8C4A_to_EB_BDA4();
            return;
        }
        set_ram44FE_D7_BFC6();
        (void)hal_eb_fn_EB_96DA();
        g_ecu_power_mode = ECU_POWER_MODE_3;
        thunk_D6_8C4A_to_EB_BDA4();
        sched->lifecycle_state = SCHED_LIFECYCLE_SLEEP;
        sched->state_entered = 0u;
        break;

    case SCHED_LIFECYCLE_WAKE_WARMUP:
        if (sched->state_entered == 0u) {
            sched->state_entered = 1u;
            sched->state_ticks = 0u;
        }
        g_ecu_power_mode = ECU_POWER_MODE_1;
        if (sched->state_ticks < SCHED_WARMUP_TICKS) {
            run_timeslice_slots = false;
        } else {
            sched->lifecycle_state--; /* 2 -> 1 (SCHED_LIFECYCLE_ACTIVE) */
            sched->state_entered = 0u;
        }
        break;

    case SCHED_LIFECYCLE_SLEEP:
        if (sched->state_entered == 0u) {
            sched->state_entered = 1u;
        }
        if (rmw_ram14EC_D7_BFDB() != 0u) {
            thunk_D6_8C4F_to_EB_BDCD();
            set_ram44FE_D7_BFD6();
            g_ecu_power_mode = ECU_POWER_MODE_1;
            sched->lifecycle_state = SCHED_LIFECYCLE_WAKE_WARMUP;
            sched->state_entered = 0u;
            run_timeslice_slots = false;
        } else {
            g_ecu_power_mode = ECU_POWER_MODE_3;
            thunk_D6_8C54_to_EB_B617();
        }
        break;

    case SCHED_LIFECYCLE_FAULT_HOLD:
        if (sched->state_entered == 0u) {
            sched->state_entered = 1u;
            set_ram14F0_EB_964A();
        }
        g_ecu_power_mode = ECU_POWER_MODE_2;
        run_timeslice_slots = false;
        break;

    case SCHED_LIFECYCLE_SLEEP_EXIT:
        if (hal_eb_fn_EB_965A() != 0u) {
            sched->lifecycle_state = SCHED_LIFECYCLE_FAULT_HOLD;
        } else if (hal_eb_fn_EB_965A() == 0u) {
            g_ecu_power_mode = ECU_POWER_MODE_0;
            thunk_D6_8F02_to_D6_8FC7();
            sched->lifecycle_state = SCHED_LIFECYCLE_ACTIVE;
        }
        break;

    default:
        sched->lifecycle_state = SCHED_LIFECYCLE_INIT_WAIT;
        diag_fault_log_report(FAULT_CODE_SCHED_BAD_STATE);
        break;
    }

    if (g_ecu_power_mode != ECU_POWER_MODE_4) {
        if (run_timeslice_slots) {
            sys_d6_sm_D6_9096();
        }
        sys_d6_fn_D6_8F11();
    }

    if (sched->state_ticks < SCHED_STATE_TICK_CAP) {
        sched->state_ticks++;
    }
}

/**
 * @brief 11-slot time-slice task table dispatcher iterating over 7-byte entries
 *        at 0x36B6..0x3702 (slots 0..10).
 *
 * Original symbol: sys_d6_sm_D6_9096 (FUN_759096) @ 0x759096 [D6:9096]
 * Status: CONFIRMED (switch table at 0x7590AB [cnt=5, def=0x65->9112, cases
 *         0x05/0x22/0x39/0x72/0x72] decoded from page_D6.asm L3374..3487; note
 *         opcode 0x63 at 0x75910C is indexed DEC `countdown--`).
 */
void sys_d6_sm_D6_9096(void)
{
    for (uint8_t slot_idx = 0u; slot_idx < SCHED_TIMESLICE_SLOT_COUNT; slot_idx++) {
        volatile sched_timeslice_slot_t *slot = &g_sched_timeslice_slots[slot_idx];

        switch (slot->state) {
        case SCHED_SLOT_STATE_RUN:
            if (slot->countdown == 0u) {
                slot->countdown = slot->period;
                cpu_far_call(slot->ppage, slot->addr16);
            }
            slot->countdown--;
            break;

        case SCHED_SLOT_STATE_SUSPENDED:
            if (slot->countdown == 0u) {
                slot->countdown = slot->period;
            }
            slot->countdown--;
            break;

        case SCHED_SLOT_STATE_ONESHOT:
            if (slot->countdown == 0u) {
                slot->countdown = slot->period;
                slot->state = SCHED_SLOT_STATE_RUN;
                cpu_far_call(slot->ppage, slot->addr16);
            }
            slot->countdown--;
            break;

        case SCHED_SLOT_STATE_PAUSED:
        case SCHED_SLOT_STATE_DISABLED:
            /* Hold countdown without executing callback */
            break;

        default:
            slot->state = SCHED_SLOT_STATE_DISABLED;
            break;
        }
    }
}

/**
 * @brief Samples the 16-bit idle-loop counter (0x451E) every 10 ms tick and
 *        accumulates 20-tick (200 ms) windows plus a 31/32 IIR exponential
 *        moving average with post-warmup min/max watermarks.
 *
 * Original symbol: sys_d6_fn_D6_8F11 (FUN_758f11) @ 0x758F11 [D6:8F11]
 * Status: CONFIRMED arithmetic from page_D6.asm L3117..3189;
 *         INFERRED CPU-load measurement domain label.
 */
void sys_d6_fn_D6_8F11(void)
{
    volatile sched_lifecycle_ctx_t *sched = g_sched_ctx;
    uint16_t idle_ticks = sched->cpu_idle_cnt;
    sched->cpu_idle_cnt = 0u;

    sched->idle_window_sum += idle_ticks;
    sched->idle_sample_idx++;

    if (sched->idle_sample_idx >= CPU_LOAD_WINDOW_SAMPLES) {
        /* 32-bit EMA: acc = (acc * 31) / 32 + window_sum */
        sched->idle_ema_acc = ((sched->idle_ema_acc * 31u) >> 5) + sched->idle_window_sum;

        if (g_idle_ema_warmup_cnt == 0u) {
            if (sched->idle_ema_acc < g_idle_ema_min) {
                g_idle_ema_min = sched->idle_ema_acc;
            }
            if (sched->idle_ema_acc > sched->idle_ema_max) {
                sched->idle_ema_max = sched->idle_ema_acc;
            }
        } else {
            g_idle_ema_warmup_cnt--;
        }

        if (sched->idle_window_sum > sched->idle_window_max) {
            sched->idle_window_max = sched->idle_window_sum;
        }
        if (sched->idle_window_sum < g_idle_window_min) {
            g_idle_window_min = sched->idle_window_sum;
        }

        sched->idle_sample_idx = 0u;
        sched->idle_window_sum = 0u;
    }
}

/* ========================================================================== */
/* 3. Task 1 Inter-Task IPC Snapshot (Resource 1 Critical Section)            */
/* ========================================================================== */

/**
 * @brief Copies 25 bytes of Task 1 state and PowerMode_0Off_9Crank (0x1310)
 *        into the Task 1 -> Task 2 shared IPC snapshot buffer (0x599E..0x59B6)
 *        while holding OSEK Resource 1.
 *
 * Original symbol: task1_snapshot_out (FUN_7aa05c) @ 0x7AA05C [EA:A05C]
 * Status: CONFIRMED (recovered directly from page_EA.asm L6025..6069; Ghidra's
 *         decompiler eliminated all memory stores as dead local writes).
 */
void task1_snapshot_out(void)
{
    g_ipc_tx_buf_599E[6]  = g_ipc_src_buf_59B8[0];  /* 0x59B8 -> 0x59A4 */
    g_ipc_tx_buf_599E[7]  = g_ipc_src_buf_59B8[2];  /* 0x59BA -> 0x59A5 */
    g_ipc_tx_buf_599E[8]  = g_ipc_src_buf_59B8[3];  /* 0x59BB -> 0x59A6 (STD 0x59BA) */
    g_ipc_tx_buf_599E[9]  = g_ipc_src_buf_59B8[4];  /* 0x59BC -> 0x59A7 */
    g_ipc_tx_buf_599E[10] = g_ipc_src_buf_59B8[5];  /* 0x59BD -> 0x59A8 */
    g_ipc_tx_buf_599E[11] = g_ipc_src_buf_59B8[6];  /* 0x59BE -> 0x59A9 */
    g_ipc_tx_buf_599E[12] = g_ipc_src_buf_59B8[7];  /* 0x59BF -> 0x59AA (STD 0x59BE) */
    g_ipc_tx_buf_599E[13] = g_ipc_src_buf_59B8[8];  /* 0x59C0 -> 0x59AB */
    g_ipc_tx_buf_599E[14] = g_ipc_src_buf_59B8[9];  /* 0x59C1 -> 0x59AC */
    g_ipc_tx_buf_599E[15] = g_ipc_src_buf_59B8[10]; /* 0x59C2 -> 0x59AD */
    g_ipc_tx_buf_599E[16] = g_ipc_src_buf_59B8[11]; /* 0x59C3 -> 0x59AE */
    g_ipc_tx_buf_599E[17] = g_ipc_src_buf_59B8[12]; /* 0x59C4 -> 0x59AF */
    g_ipc_tx_buf_599E[18] = g_ipc_src_buf_59B8[13]; /* 0x59C5 -> 0x59B0 */
    g_ipc_tx_buf_599E[19] = g_ipc_src_buf_59B8[14]; /* 0x59C6 -> 0x59B1 */
    g_ipc_tx_buf_599E[20] = g_ipc_src_buf_59B8[15]; /* 0x59C7 -> 0x59B2 (STD 0x59C6) */
    g_ipc_tx_buf_599E[21] = g_ipc_src_buf_59B8[16]; /* 0x59C8 -> 0x59B3 */
    g_ipc_tx_buf_599E[22] = g_ipc_src_buf_59B8[17]; /* 0x59C9 -> 0x59B4 */
    g_ipc_tx_buf_599E[23] = g_power_mode_0off_9crank; /* 0x1310 -> 0x59B5 */
    g_ipc_tx_buf_599E[24] = g_ipc_src_flag_59E9;    /* 0x59E9 -> 0x59B6 */
    g_ipc_tx_buf_599E[0]  = g_ipc_src_buf_59B8[18]; /* 0x59CA -> 0x599E */
    g_ipc_tx_buf_599E[1]  = g_ipc_src_buf_59B8[19]; /* 0x59CB -> 0x599F */
    g_ipc_tx_buf_599E[2]  = g_ipc_src_buf_59B8[20]; /* 0x59CC -> 0x59A0 */
    g_ipc_tx_buf_599E[3]  = g_ipc_src_buf_59B8[21]; /* 0x59CD -> 0x59A1 */
    g_ipc_tx_buf_599E[4]  = g_ipc_src_buf_59B8[22]; /* 0x59CE -> 0x59A2 */
    g_ipc_tx_buf_599E[5]  = g_ipc_src_buf_59B8[23]; /* 0x59CF -> 0x59A3 */
}

/* ========================================================================== */
/* 4. Task 1 Periodic BIST Dispatcher                                         */
/* ========================================================================== */

/**
 * @brief Sets fault bitmask flag(s) in g_bist_fault_mask (0x4568).
 *
 * Original symbol: set_ram4568_D6_A15B (FUN_75a15b) @ 0x75A15B [D6:A15B]
 * Status: CONFIRMED (page_D6.asm L6226..6230: ORAB into 0x4568).
 */
void set_ram4568_D6_A15B(uint8_t fault_mask)
{
    g_bist_ctx->fault_mask |= fault_mask;
}

/**
 * @brief Round-robin Task 1 built-in self-test (BIST) dispatcher cycling
 *        through 5 hardware/memory integrity tests (steps 0..4 in 0x4567).
 *        Step 0 clears the accumulated BIST fault mask (0x4568) before testing.
 *        Each test returns a fixed pass token; mismatches latch a bit in 0x4568.
 *
 * Original symbol: bist_task1_dispatcher (FUN_75a165) @ 0x75A165 [D6:A165]
 * Status: CONFIRMED (switch table at 0x75A17A [cnt=5, def=0x44->A1C0, cases
 *         0x05/0x15/0x21/0x2D/0x39] decoded from page_D6.asm L6252..6324;
 *         exact domain scopes of steps 1..4 are INFERRED pending full BIST body RE).
 */
void bist_task1_dispatcher(void)
{
    volatile bist_ctx_t *bist = g_bist_ctx;

    if (bist->step_idx >= BIST_STEP_COUNT) {
        bist->step_idx = 0u;
    }

    switch (bist->step_idx) {
    case 0u:
        set_ram4568_E2_BFFC();
        if (bist_cpu_alu_test() != BIST_TOKEN_CPU_ALU_OK) {
            set_ram4568_D6_A15B(BIST_FAULT_CPU_ALU);
        }
        break;

    case 1u:
        if (sys_d6_fn_D6_A625() != BIST_TOKEN_STEP1_OK) {
            set_ram4568_D6_A15B(BIST_FAULT_STEP1);
        }
        break;

    case 2u:
        if (sys_d6_fn_D6_AA58() != BIST_TOKEN_STEP2_OK) {
            set_ram4568_D6_A15B(BIST_FAULT_STEP2);
        }
        break;

    case 3u:
        if (sys_d6_fn_D6_B09A() != BIST_TOKEN_STEP3_OK) {
            set_ram4568_D6_A15B(BIST_FAULT_STEP3);
        }
        break;

    case 4u:
        if (sys_d4_fn_D4_8000() != BIST_TOKEN_STEP4_OK) {
            set_ram4568_D6_A15B(BIST_FAULT_STEP4);
        }
        break;

    default:
        set_ram4568_D6_A15B(BIST_FAULT_INVALID_STEP);
        break;
    }

    bist->step_idx++;
}

/* ========================================================================== */
/* 5. Task Execution Trace Hooks & Fault Ring-Buffer Logger                   */
/* ========================================================================== */

/**
 * @brief Pushes a trace marker onto the per-task call-trace stack (max depth 25)
 *        under critical-section protection (os_stack_mon_enter/exit). Arms
 *        state 1 -> 2 on first call and reports error 0 on stack overflow.
 *
 * Original symbol: os_trace_start (FUN_75bb69) @ 0x75BB69 [D6:BB69]
 * Status: CONFIRMED (page_D6.asm L9445..9496).
 */
void os_trace_start(uint16_t task_id, uint16_t marker_id)
{
    uint8_t saved_ccr;
    os_stack_mon_enter(&saved_ccr);

    volatile os_trace_slot_t *slot = &g_os_trace_slots[task_id];
    if (slot->state == 1) {
        slot->state = 2;
    }

    if ((slot->state == 2) && ((int16_t)task_id < 2)) {
        if (slot->depth < OS_TRACE_MAX_DEPTH) {
            slot->stack[slot->depth] = marker_id;
            slot->depth++;
        } else {
            slot->ok_flag = 0u;
            sys_d6_fn_D6_BCCF(OS_TRACE_ERR_OVERFLOW, marker_id, task_id);
        }
    }

    os_stack_mon_exit(&saved_ccr);
}

/**
 * @brief Pops and verifies a trace marker from the per-task call-trace stack
 *        under critical-section protection. Reports error 2 on underflow or
 *        error 1 if the popped marker does not match `marker_id`.
 *
 * Original symbol: os_trace_end (FUN_75bbd8) @ 0x75BBD8 [D6:BBD8]
 * Status: CONFIRMED (page_D6.asm L9507..9560).
 */
void os_trace_end(uint16_t task_id, uint16_t marker_id)
{
    uint8_t saved_ccr;
    os_stack_mon_enter(&saved_ccr);

    volatile os_trace_slot_t *slot = &g_os_trace_slots[task_id];
    if ((slot->state == 2) && ((int16_t)task_id < 2)) {
        if (slot->depth == 0u) {
            slot->ok_flag = 0u;
            sys_d6_fn_D6_BCCF(OS_TRACE_ERR_UNDERFLOW, marker_id, task_id);
        } else {
            uint8_t top_idx = slot->depth - 1u;
            if (slot->stack[top_idx] != marker_id) {
                slot->ok_flag = 0u;
                sys_d6_fn_D6_BCCF(OS_TRACE_ERR_MISMATCH, marker_id, task_id);
            } else {
                slot->stack[top_idx] = 0x00FFu;
                slot->depth--;
            }
        }
    }

    os_stack_mon_exit(&saved_ccr);
}

/**
 * @brief Appends a 16-bit runtime/BIST/scheduler fault code to the 16-entry
 *        circular fault ring buffer (0x44DE..0x44FD), wrapping g_fault_log_head
 *        (0x36A7) across 0..15 and saturating g_fault_log_count (0x44DA) at 16.
 *
 * Original symbol: diag_fault_log_report (FUN_75ff36) @ 0x75FF36 [D7:BF36]
 * Status: CONFIRMED (page_D7.asm L8217..8236).
 */
void diag_fault_log_report(uint16_t fault_code)
{
    volatile fault_log_ring_t *log = g_fault_log;

    if (g_fault_log_head >= (FAULT_LOG_RING_SIZE - 1u)) {
        g_fault_log_head = 0u;
    } else {
        g_fault_log_head++;
    }

    log->entries[g_fault_log_head] = fault_code;

    if (log->count < FAULT_LOG_RING_SIZE) {
        log->count++;
    }
}

/* ========================================================================== */
/* 6. Periodic HAL Slot Dispatchers (E8:AF7E, E8:B035, E8:B063)               */
/* ========================================================================== */

/**
 * @brief Periodic HAL slot 0 dispatcher: iterates over up to 5 registered
 *        descriptor pointers in g_hal_slot0_ptrs (0x4405), executing trigger
 *        (mode 1) and periodic/retry-supervised (mode 2) far callbacks.
 *
 * Original symbol: sched_hal_slot_0 (FUN_7a2f7e) @ 0x7A2F7E [E8:AF7E]
 * Status: CONFIRMED mechanics (page_E8.asm L10599..10670);
 *         INFERRED struct field names.
 */
void sched_hal_slot_0(void)
{
    for (g_hal_slot0_idx = 0u; g_hal_slot0_idx < HAL_SLOT0_COUNT; g_hal_slot0_idx++) {
        hal_slot_desc_t *desc = g_hal_slot0_ptrs[g_hal_slot0_idx];
        g_hal_slot0_cur = desc;

        if (desc == NULL) {
            continue;
        }

        hal_slot_state_t *st = desc->state;
        if (st->mode == HAL_SLOT0_MODE_TRIGGER) {
            cpu_far_call(desc->fn_start->ppage, desc->fn_start->addr16);
            g_hal_slot0_cur->state->phase_a_done = 0u;

            cpu_far_call(desc->fn_stop->ppage, desc->fn_stop->addr16);
            g_hal_slot0_cur->state->retry_cnt = 0u;
        } else if (st->mode == HAL_SLOT0_MODE_PERIODIC) {
            if ((desc->retry_limit != 0u) && (st->retry_cnt == desc->retry_limit)) {
                st->mode = HAL_SLOT0_MODE_LIMIT_HIT;
                if (g_hal_slot0_cur->state->err_cb_enable == 1u) {
                    cpu_far_call(desc->fn_err->ppage, desc->fn_err->addr16);
                }
            }

            st = g_hal_slot0_cur->state;
            if (st->tick_cnt == g_hal_slot0_cur->period_ticks) {
                st->mode = HAL_SLOT0_MODE_TRIGGER;
                g_hal_slot0_cur->state->retry_cnt++;
                g_hal_slot0_cur->state->tick_cnt = 0u;

                cpu_far_call(g_hal_slot0_cur->fn_start->ppage,
                             g_hal_slot0_cur->fn_start->addr16);
                g_hal_slot0_cur->state->phase_a_done = 0u;

                cpu_far_call(g_hal_slot0_cur->fn_stop->ppage,
                             g_hal_slot0_cur->fn_stop->addr16);
            } else {
                st->tick_cnt++;
            }
        }
    }
}

/**
 * @brief Periodic HAL slot 1 dispatcher: samples ADC readiness (E8:9FC2 bit 3),
 *        runs battery voltage monitor E8:B07C() (updating 0x4414 bit 0 with
 *        hysteresis) or clears 0x4414[2:0], and drives shutdown output E8:B128()
 *        plus E8:A287(0) when battery-OK is low or slot 1 transition is pending.
 *
 * Original symbol: sched_hal_slot_1 (FUN_7a3035) @ 0x7A3035 [E8:B035]
 * Status: CONFIRMED (page_E8.asm L10700..10717).
 */
void sched_hal_slot_1(void)
{
    uint8_t adc_status = hal_e8_fn_E8_9FC2();
    if ((adc_status & HAL_ADC_READY_BIT) != 0u) {
        hal_e8_fn_E8_B07C();
    } else {
        g_hal_batt_status_flags &= ~HAL_BATT_STAT_CLEAR_MASK;
    }

    if (((g_hal_batt_status_flags & HAL_BATT_STAT_OK_BIT) == 0u) ||
        ((g_hal_batt_status_flags & HAL_BATT_STAT_SLOT1_REQ) != 0u)) {
        hal_e8_fn_E8_B128();
        if ((g_hal_batt_status_flags & HAL_BATT_STAT_SLOT1_REQ) != 0u) {
            hal_e8_fn_E8_A287(0u);
            g_hal_batt_active_flag = 0u;
        }
    }
}

/**
 * @brief Periodic HAL slot 2 dispatcher: drives enable output E8:B0EC() when
 *        battery-OK (0x4414 bit 0) is low or slot 2 transition (bit 2) is set,
 *        and latches g_hal_batt_active_flag (0x59EF = 1) when bit 2 is set.
 *
 * Original symbol: sched_hal_slot_2 (FUN_7a3063) @ 0x7A3063 [E8:B063]
 * Status: CONFIRMED (page_E8.asm L10728..10736).
 */
void sched_hal_slot_2(void)
{
    if (((g_hal_batt_status_flags & HAL_BATT_STAT_OK_BIT) == 0u) ||
        ((g_hal_batt_status_flags & HAL_BATT_STAT_SLOT2_REQ) != 0u)) {
        hal_e8_fn_E8_B0EC();
        if ((g_hal_batt_status_flags & HAL_BATT_STAT_SLOT2_REQ) != 0u) {
            g_hal_batt_active_flag = 1u;
        }
    }
}
