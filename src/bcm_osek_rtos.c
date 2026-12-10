/**
 * @file bcm_osek_rtos.c
 * @brief Reverse-engineered OSEK/VDX OS (ECC1 + BCC1 conformance) kernel
 *        located in fixed upper flash (PPAGE 0xFF, 0x7FD0C2..0x7FD830).
 *
 * Covers all 13 RTOS functions in disasm/decompiled_fixed.c (lines 851-2361):
 *   - osInitAutoStartAlarms     (FUN_7fd0c2       @ 0x7FD0C2)
 *   - osFireAlarmAction         (FUN_7fd13b       @ 0x7FD13B)
 *   - osAdvanceCounterAlarms    (FUN_7fd171       @ 0x7FD171)
 *   - osStopTickTimer           (FUN_7fd2e4       @ 0x7FD2E4)
 *   - osTickISR                 (ISR_Vect26_D2EB  @ 0x7FD2EB)
 *   - j_osStopTickTimer         (thunk_FUN_7fd2e4 @ 0x7FD376)
 *   - osStartTickTimer          (FUN_7fd379       @ 0x7FD379)
 *   - osSetEvent_Core           (FUN_7fd397       @ 0x7FD397)
 *   - osInitInterruptPriorities (FUN_7fd440       @ 0x7FD440)
 *   - osIsrExitAndDispatch      (FUN_7fd482       @ 0x7FD482)
 *   - osReadyQueueInsert        (FUN_7fd60c       @ 0x7FD60C)
 *   - osSwiDispatchISR          (ISR_Vect04_D653  @ 0x7FD653)
 *   - StartOS                   (FUN_7fd721       @ 0x7FD721)
 *
 * Plus 8 OSEK API functions recovered from undisassembled bytes in FF:D206..D830
 * (missed by Ghidra because callers are tasks reached via indirect table 0xFF:CC13):
 *   - osSetAbsAlarm_Core        (@ 0x7FD206)
 *   - SetRelAlarm               (@ 0x7FD291)
 *   - ClearEvent                (@ 0x7FD3CB)
 *   - WaitEvent                 (@ 0x7FD3F5)
 *   - GetResource               (@ 0x7FD514)
 *   - ReleaseResource           (@ 0x7FD564)
 *   - osRescheduleCurrentTask   (@ 0x7FD5C3)
 *   - TerminateTask             (@ 0x7FD802)
 *
 * Architecture summary:
 *   - 3 static tasks (0xFF:CC11 = 3):
 *       Task 0: Idle loop (prio 0, startup stack 0x1100, calls D6:92BE)
 *       Task 1: Extended task (D6:92C3, prio 1, autostart, private stack 0x6E41..0x7142)
 *       Task 2: Basic task (D6:9320, prio 2, non-preemptive, shared stack, Alarm 1)
 *   - System tick: ECT Modulus Down-Counter (HW Vector 0xFFCA, IPL 2, prescaler /4,
 *     reload 0xF424 = 62,500 ticks).
 *   - Context switch: SWI (0x3F -> HW Vector 0xFFF6 -> osSwiDispatchISR @ 0x7FD653).
 *   - ORTI SERVICETRACE instrumentation written to osOrtiServiceId (0x6E3E) and
 *     osOrtiPendingServiceId (0x6E3F).
 */

#include "bcm_fixed_upper.h"

/* Helper: modular counter addition (base + delta) mod (max_val + 1) */
static uint16_t os_counter_add_mod(uint16_t base, uint16_t delta, uint16_t max_val)
{
    uint16_t rem = (uint16_t)(max_val - base);
    if (rem < delta) {
        return (uint16_t)(delta - (uint16_t)(rem + 1u));
    }
    return (uint16_t)(base + delta);
}

/* Helper: launch a newly activated task on its initial or shared stack */
static void os_launch_new_task(uint8_t task_id)
{
    osTaskState[task_id] &= (uint8_t)~OS_TASK_FIRST_START;

    if (task_id < 2u) {
        /* Extended / dedicated-stack tasks load their configured SP from 0xFF:CC22 */
        cpu_set_sp(osTaskInitSP[task_id]);
    } else {
        /* Basic tasks (>= 2) share the stack of the preempted task */
        uint8_t owner = osSharedStackOwners[osSharedStackIdx];
        cpu_set_sp(osTaskSP[owner]);
        osSharedStackIdx++;
        osSharedStackOwners[osSharedStackIdx] = task_id;
    }

    osOrtiServiceId = osOrtiPendingServiceId;
    cpu_set_ccrh(0u); /* Drop IPL to 0 before entering task body */

    const os_far_entry_t *entry = &osTaskEntryTable[task_id];
    cpu_far_call(entry->ppage, entry->addr16);
}

/* ========================================================================== */
/* Alarm & Counter Management                                                 */
/* ========================================================================== */

/**
 * @brief Inserts all autostart alarms (1 entry: Alarm 0 on Counter 0) into
 *        their counter linked lists during StartOS().
 *
 * Original symbol: FUN_7fd0c2 @ 0x7FD0C2 [FF:D0C2]
 */
void osInitAutoStartAlarms(void)
{
    for (uint8_t i = 0u; i < OS_NUM_AUTO_ALARMS; i++) {
        uint8_t  counter_id = osAlarmCounter[i];
        uint16_t start      = osAutoAlarmStart[i];
        uint16_t expiry     = os_counter_add_mod(osCounterValue[counter_id],
                                                 start,
                                                 osCounterMax[counter_id]);

        osAlarmExpiry[i] = expiry;
        osAlarmCycle[i]  = osAutoAlarmCycle[i];

        /* Push alarm onto head of counter's intrusive singly-linked list */
        osAlarmNext[i]                 = osCounterAlarmHead[counter_id];
        osCounterAlarmHead[counter_id] = i;

        if (expiry == 0u) {
            osFireAlarmAction(i);
        }
    }
}

/**
 * @brief Executes the configured action for an expired alarm: either SetEvent
 *        (when osAlarmEvent[alarm_id] != 0) or ActivateTask (when == 0).
 *
 * Original symbol: FUN_7fd13b @ 0x7FD13B [FF:D13B]
 * Calling convention: B = alarm_id
 */
void osFireAlarmAction(uint8_t alarm_id)
{
    uint8_t task = osAlarmTask[alarm_id];
    uint8_t ev   = osAlarmEvent[alarm_id];

    osScratchPrev = task;

    if (ev != 0u) {
        /* Alarm action: SetEvent(task, ev) if task is currently active */
        if ((osTaskState[task] & OS_TASK_ACTIVE) != 0u) {
            (void)osSetEvent_Core(ev, task);
        }
    } else if ((osTaskState[task] & OS_TASK_ACTIVE) == 0u) {
        /* Alarm action: ActivateTask(task) if currently suspended */
        osTaskState[task] |= (uint8_t)(OS_TASK_ACTIVE | OS_TASK_FIRST_START);
        if (task <= 1u) {
            osSetEventArr[task - 1u] = 0u;
        }
        (void)osReadyQueueInsert(task);
    }
}

/**
 * @brief Walks the active alarm list of a counter, firing all alarms whose
 *        expiry matches osCounterValue[counter_id]. Unlinks one-shot alarms
 *        (cycle == 0) and reloads cyclic alarms modulo (osCounterMax + 1).
 *
 * Original symbol: FUN_7fd171 @ 0x7FD171 [FF:D171]
 * Calling convention: B = counter_id
 */
void osAdvanceCounterAlarms(uint8_t counter_id)
{
    volatile uint8_t *link_ptr = &osCounterAlarmHead[counter_id];

    while (*link_ptr != OS_INVALID_ID) {
        uint8_t alarm_id = *link_ptr;

        if (osAlarmExpiry[alarm_id] == osCounterValue[counter_id]) {
            osFireAlarmAction(alarm_id);
            alarm_id = *link_ptr; /* Re-read in case action modified list */

            uint16_t cycle = osAlarmCycle[alarm_id];
            if (cycle == 0u) {
                /* One-shot alarm: unlink and mark inactive (next[a] == a) */
                *link_ptr             = osAlarmNext[alarm_id];
                osAlarmNext[alarm_id] = alarm_id;
            } else {
                /* Cyclic alarm: advance expiry modulo (max + 1) */
                osAlarmExpiry[alarm_id] = os_counter_add_mod(osAlarmExpiry[alarm_id],
                                                             cycle,
                                                             osCounterMax[counter_id]);
                link_ptr = &osAlarmNext[alarm_id];
            }
        } else {
            link_ptr = &osAlarmNext[alarm_id];
        }
    }
}

/**
 * @brief Internal absolute-alarm insertion helper called by SetRelAlarm.
 *        Returns E_OS_STATE (7) if the alarm is already active.
 *
 * Address: 0x7FD206 [FF:D206] (recovered from undisassembled bytes)
 */
uint8_t osSetAbsAlarm_Core(uint8_t alarm_id, uint16_t start, uint16_t cycle)
{
    uint8_t saved_ipl = cpu_get_ccrh();
    cpu_set_ccrh(2u);

    if (osAlarmNext[alarm_id] != alarm_id) {
        osLastError = E_OS_STATE;
        cpu_set_ccrh(saved_ipl);
        return E_OS_STATE;
    }

    uint8_t counter_id = osAlarmCounter[alarm_id];
    osAlarmExpiry[alarm_id]        = start;
    osAlarmCycle[alarm_id]         = cycle;
    osAlarmNext[alarm_id]          = osCounterAlarmHead[counter_id];
    osCounterAlarmHead[counter_id] = alarm_id;

    if (start == osCounterValue[counter_id]) {
        osAdvanceCounterAlarms(counter_id);
        if (osIsrNesting == 0u &&
            (osTaskFlags[osCurTask] & OS_FLAG_NON_PREEMPTIVE) == 0u &&
            osReadyNext[0] != osCurTask) {
            cpu_swi();
        }
    }

    cpu_set_ccrh(saved_ipl);
    return E_OK;
}

/**
 * @brief OSEK SetRelAlarm() service (ORTI trace 0x85 / 0x84).
 *
 * Address: 0x7FD291 [FF:D291] (recovered from undisassembled bytes)
 */
uint8_t SetRelAlarm(uint8_t alarm_id, uint16_t increment, uint16_t cycle)
{
    osOrtiServiceId        = ORTI_SET_REL_ALARM_ENTER;
    osOrtiPendingServiceId = ORTI_SET_REL_ALARM_EXIT;

    uint8_t  counter_id = osAlarmCounter[alarm_id];
    uint16_t start      = os_counter_add_mod(osCounterValue[counter_id],
                                             increment,
                                             osCounterMax[counter_id]);

    uint8_t status = osSetAbsAlarm_Core(alarm_id, start, cycle);
    osOrtiServiceId = ORTI_SET_REL_ALARM_EXIT;
    return status;
}

/* ========================================================================== */
/* ECT Modulus Down-Counter System Tick Driver & ISR                          */
/* ========================================================================== */

/**
 * @brief Disables the ECT Modulus Down-Counter interrupt and clears MCZF.
 *
 * Original symbol: FUN_7fd2e4 @ 0x7FD2E4 [FF:D2E4]
 */
void osStopTickTimer(void)
{
    REG_ECT_MCCTL &= (uint8_t)~ECT_MCCTL_MCZI; /* Disable underflow IRQ   */
    REG_ECT_MCFLG |= ECT_MCFLG_MCZF;           /* Clear pending MCZF flag */
}

/**
 * @brief Category-2 System Tick ISR (HW Vector 0xFFCA, Trampoline Index 26).
 *        Switches to the dedicated ISR stack (0x6E1F) on first nesting level,
 *        clears MCZF, increments Counter 0, processes expired alarms, and
 *        invokes osIsrExitAndDispatch() for preemptive rescheduling.
 *
 * Original symbol: ISR_Vect26_D2EB @ 0x7FD2EB [FF:D2EB]
 */
void osTickISR(void)
{
    /* Hardware pushed PC, Y, X, D, CCR; save paging registers */
    uint8_t saved_ppage = REG_PPAGE;
    uint8_t saved_epage = REG_EPAGE;
    uint8_t saved_gpage = REG_GPAGE;
    uint8_t saved_rpage = REG_RPAGE;

    osOrtiInIsr = 1u;

    /* Switch from task stack to dedicated 201-byte ISR stack on outermost ISR */
    if (osIsrNesting == 0u) {
        osCurSP             = cpu_get_sp();
        osTaskSP[osCurTask] = osCurSP;
        cpu_set_sp(OS_ISR_STACK_TOP);
    }
    osIsrNesting++;

    /* Re-enable higher-priority Cat-1 interrupts (IPL 3), run tick at IPL 2 */
    cpu_cli();
    REG_ECT_MCFLG |= ECT_MCFLG_MCZF;
    cpu_set_ccrh(2u);

    /* Increment System Counter 0 with wrap at osCounterMax[0] (0xFFFF) */
    if (osCounterValue[0] == osCounterMax[0]) {
        osCounterValue[0] = 0u;
    } else {
        osCounterValue[0]++;
    }

    osAdvanceCounterAlarms(0u);
    osIsrExitAndDispatch();

    /* Restore (possibly newly selected) task stack when leaving outermost ISR */
    if (osIsrNesting == 0u) {
        osCurSP = osTaskSP[osCurTask];
        cpu_set_sp(osCurSP);
    }

    /* Restore paging registers and return from interrupt */
    REG_RPAGE = saved_rpage;
    REG_GPAGE = saved_gpage;
    REG_EPAGE = saved_epage;
    REG_PPAGE = saved_ppage;
    cpu_rti();
}

/**
 * @brief Jump thunk to osStopTickTimer (0x7FD2E4).
 *
 * Original symbol: thunk_FUN_7fd2e4 @ 0x7FD376 [FF:D376]
 */
void j_osStopTickTimer(void)
{
    osStopTickTimer();
}

/**
 * @brief Configures and starts the ECT Modulus Down-Counter as the OSEK
 *        periodic system tick (precision prescaler /4, reload 0xF424 = 62,500).
 *
 * Original symbol: FUN_7fd379 @ 0x7FD379 [FF:D379]
 */
void osStartTickTimer(void)
{
    j_osStopTickTimer();

    REG_ECT_TSCR1   |= ECT_TSCR1_PRNT;           /* Enable precision prescalers */
    REG_ECT_PTMCPSR  = 0x03u;                    /* Modulus prescaler = /4      */
    REG_ECT_MCCTL   &= (uint8_t)~ECT_MCCTL_MCEN; /* Stop counter before config  */
    REG_ECT_MCCTL   |= ECT_MCCTL_MODMC;          /* Periodic modulus mode       */
    REG_ECT_MCCTL   |= ECT_MCCTL_MCEN;           /* Enable modulus counter      */
    REG_ECT_MCCNT    = 0xF424u;                  /* 62,500 ticks (f_bus/250000) */
    REG_ECT_MCCTL   |= ECT_MCCTL_FLMC;           /* Force immediate reload      */
    REG_ECT_MCCTL   |= ECT_MCCTL_MCZI;           /* Enable underflow interrupt  */
}

/* ========================================================================== */
/* Event Management (Extended Task 1)                                         */
/* ========================================================================== */

/**
 * @brief Sets event bits for an extended task and moves it from WAITING to
 *        READY if any awaited event bit is now set.
 *
 * Original symbol: FUN_7fd397 @ 0x7FD397 [FF:D397]
 * Calling convention: B = mask, stack byte = task_id; returns 1 in B if the
 *                     woken task became the new ready-queue head, else 0.
 *
 * Note: At 0x7FD3C6, CodeWarrior emits an overlapping `CPS #0xC601` (`8F C6 01`)
 *       skip trick to branchlessly return 0 vs 1 in B.
 */
uint8_t osSetEvent_Core(uint8_t mask, uint8_t task_id)
{
    osSetEventArr[task_id - 1u] |= mask;

    if (((osTaskState[task_id] & OS_TASK_WAITING) != 0u) &&
        ((osWaitEventArr[task_id - 1u] & osSetEventArr[task_id - 1u]) != 0u)) {
        osTaskState[task_id] &= (uint8_t)~OS_TASK_WAITING;
        return (osReadyQueueInsert(task_id) == 0u) ? 1u : 0u;
    }

    return 0u;
}

/**
 * @brief OSEK ClearEvent() service (ORTI trace 0x43 / 0x42).
 *
 * Address: 0x7FD3CB [FF:D3CB] (recovered from undisassembled bytes)
 */
uint8_t ClearEvent(uint8_t mask)
{
    osOrtiServiceId        = ORTI_CLEAR_EVENT_ENTER;
    osOrtiPendingServiceId = ORTI_CLEAR_EVENT_EXIT;

    uint8_t saved_ipl = cpu_get_ccrh();
    cpu_set_ccrh(2u);

    osSetEventArr[osCurTask - 1u] &= (uint8_t)~mask;

    cpu_set_ccrh(saved_ipl);
    osOrtiServiceId = ORTI_CLEAR_EVENT_EXIT;
    return E_OK;
}

/**
 * @brief OSEK WaitEvent() service (ORTI trace 0x47 / 0x46). Blocks the calling
 *        extended task via SWI if none of the requested event bits are set.
 *
 * Address: 0x7FD3F5 [FF:D3F5] (recovered from undisassembled bytes)
 */
uint8_t WaitEvent(uint8_t mask)
{
    osOrtiServiceId        = ORTI_WAIT_EVENT_ENTER;
    osOrtiPendingServiceId = ORTI_WAIT_EVENT_EXIT;

    uint8_t saved_ipl = cpu_get_ccrh();
    cpu_set_ccrh(2u);

    uint8_t task = osCurTask;
    osWaitEventArr[task - 1u] = mask;

    if ((osSetEventArr[task - 1u] & mask) == 0u) {
        /* Unlink current task from ready queue head and enter WAITING state */
        osReadyNext[0]     = osReadyNext[task];
        osTaskState[task] |= OS_TASK_WAITING;
        cpu_swi();
    }

    cpu_set_ccrh(saved_ipl);
    osOrtiServiceId = ORTI_WAIT_EVENT_EXIT;
    return E_OK;
}

/* ========================================================================== */
/* Interrupt Priority Initialization                                          */
/* ========================================================================== */

/**
 * @brief Programs the MC9S12XEP768 S12XINT interrupt priority registers
 *        (INT_CFADDR 0x10..0xF2, 114 vectors) from the ROM table at 0xFF:CC28.
 *        Sets HW Vector 0xFFCA (ECT Modulus tick) to IPL 2 and active Cat-1
 *        peripheral interrupts to IPL 3.
 *
 * Original symbol: FUN_7fd440 @ 0x7FD440 [FF:D440]
 * Calling convention: CALL 0xD440, 0x00 -> RTC
 */
void osInitInterruptPriorities(void)
{
    uint8_t saved_ccr = cpu_get_ccr();
    cpu_sei();
    osSavedCCR_IntInit = saved_ccr;

    const uint8_t    *src = osIntCfDataTable; /* 0xFF:CC28..0xFF:CC99 (114 bytes) */
    volatile uint8_t *dst = &REG_INT_CFDATA0;

    for (uint16_t cfaddr = 0x10u; cfaddr <= 0xF2u; cfaddr += 2u) {
        if ((cfaddr & 0x0Fu) == 0u) {
            REG_INT_CFADDR = (uint8_t)cfaddr;
            dst            = &REG_INT_CFDATA0;
        }
        *dst++ = *src++;
    }

    cpu_set_ccr(osSavedCCR_IntInit);
}

/* ========================================================================== */
/* Scheduler, Resource Priority Ceiling & Context Switch                      */
/* ========================================================================== */

/**
 * @brief Cat-2 ISR exit epilogue called by osTickISR(). Decrements nesting;
 *        if leaving the outermost ISR and a higher-priority task is ready
 *        (and the preempted task is preemptive), switches osCurTask and either
 *        starts a newly activated task or prepares its PPAGE for osTickISR.
 *
 * Original symbol: FUN_7fd482 @ 0x7FD482 [FF:D482]
 */
void osIsrExitAndDispatch(void)
{
    cpu_set_ccrh(2u);
    osIsrNesting--;

    if (osIsrNesting != 0u) {
        osOrtiInIsr = 0xFFu;
        return;
    }

    osOrtiInIsr = 0u;

    /* Non-preemptive tasks (Task 2, flag 0x40) cannot be preempted by ISR exit */
    if ((osTaskFlags[osCurTask] & OS_FLAG_NON_PREEMPTIVE) != 0u) {
        return;
    }

    /* Check if ready-queue head differs from interrupted task */
    if (osReadyNext[0] == osCurTask) {
        return;
    }

    /* Save outgoing task's PPAGE and switch to ready-queue head */
    osTaskPPage[osCurTask] = REG_PPAGE;
    osCurTask              = osReadyNext[0];

    if ((osTaskState[osCurTask] & OS_TASK_FIRST_START) != 0u) {
        os_launch_new_task(osCurTask);
        /* Execution resumes here only after TerminateTask switches back */
    }

    REG_PPAGE = osTaskPPage[osCurTask];
}

/**
 * @brief OSEK GetResource() using Priority Ceiling Protocol (ORTI 0x31 / 0x30).
 *
 * Address: 0x7FD514 [FF:D514] (recovered from undisassembled bytes)
 */
uint8_t GetResource(uint8_t res_id)
{
    osOrtiServiceId        = ORTI_GET_RESOURCE_ENTER;
    osOrtiPendingServiceId = ORTI_GET_RESOURCE_EXIT;

    uint8_t saved_ipl = cpu_get_ccrh();
    cpu_set_ccrh(2u);

    uint8_t task = osCurTask;
    osResPrevRes[res_id]   = osTaskTopRes[task];
    osTaskTopRes[task]     = res_id;
    osResSavedPrio[res_id] = osTaskPrio[task];

    if (osResCeilingPrio[res_id] > osTaskPrio[task]) {
        osTaskPrio[task] = osResCeilingPrio[res_id];
    }

    cpu_set_ccrh(saved_ipl);
    osOrtiServiceId = ORTI_GET_RESOURCE_EXIT;
    return E_OK;
}

/**
 * @brief OSEK ReleaseResource() (ORTI 0x33 / 0x32). Restores saved priority
 *        and reschedules if a higher-priority task is now waiting behind it.
 *
 * Address: 0x7FD564 [FF:D564] (recovered from undisassembled bytes)
 */
uint8_t ReleaseResource(uint8_t res_id)
{
    osOrtiServiceId        = ORTI_RELEASE_RESOURCE_ENTER;
    osOrtiPendingServiceId = ORTI_RELEASE_RESOURCE_EXIT;

    uint8_t saved_ipl = cpu_get_ccrh();
    cpu_set_ccrh(2u);

    uint8_t task = osCurTask;
    osTaskTopRes[task] = osResPrevRes[res_id];
    osResPrevRes[res_id] = res_id;
    osTaskPrio[task]   = osResSavedPrio[res_id];

    if (((osTaskFlags[task] & OS_FLAG_NON_PREEMPTIVE) == 0u) &&
        (osTaskPrio[osReadyNext[task]] > osTaskPrio[task])) {
        osRescheduleCurrentTask();
    }

    cpu_set_ccrh(saved_ipl);
    osOrtiServiceId = ORTI_RELEASE_RESOURCE_EXIT;
    return E_OK;
}

/**
 * @brief Unlinks osCurTask from head of ready queue, re-inserts it at its
 *        current (lowered) priority, and triggers SWI to dispatch the new head.
 *
 * Address: 0x7FD5C3 [FF:D5C3] (recovered from undisassembled bytes)
 */
void osRescheduleCurrentTask(void)
{
    uint8_t task = osCurTask;
    osReadyNext[0] = osReadyNext[task];
    (void)osReadyQueueInsert(task);
    cpu_swi();
}

/**
 * @brief Inserts task_id into the priority-sorted intrusive ready list
 *        osReadyNext[], respecting non-preemptive current tasks (flag 0x40).
 *
 * Original symbol: FUN_7fd60c @ 0x7FD60C [FF:D60C]
 * Calling convention: B = task_id; returns predecessor node ID in B (0 = head).
 */
uint8_t osReadyQueueInsert(uint8_t task_id)
{
    uint8_t prev = ((osTaskFlags[osCurTask] & OS_FLAG_NON_PREEMPTIVE) != 0u)
                       ? osCurTask
                       : 0u;

    for (;;) {
        uint8_t cur = osReadyNext[prev];
        if (osTaskPrio[cur] < osTaskPrio[task_id]) {
            osReadyNext[task_id] = cur;
            osReadyNext[prev]    = task_id;
            return prev;
        }
        prev = cur;
    }
}

/**
 * @brief Synchronous RTOS context switch ISR (SWI 0x3F, HW Vector 0xFFF6,
 *        Trampoline Index 4). Saves outgoing task SP & PPAGE, switches
 *        osCurTask to osReadyNext[0], launches first-start tasks or resumes
 *        preempted tasks, flushes ORTI service trace, and returns via RTI.
 *
 * Original symbol: ISR_Vect04_D653 @ 0x7FD653 [FF:D653]
 */
void osSwiDispatchISR(void)
{
    /* Save paging registers onto outgoing task's stack */
    uint8_t saved_ppage = REG_PPAGE;
    uint8_t saved_epage = REG_EPAGE;
    uint8_t saved_gpage = REG_GPAGE;
    uint8_t saved_rpage = REG_RPAGE;

    cpu_cli();

    /* Save outgoing task context */
    osCurSP                = cpu_get_sp();
    osTaskSP[osCurTask]    = osCurSP;
    osTaskPPage[osCurTask] = saved_ppage;

    /* Switch to highest-priority ready task */
    osCurTask = osReadyNext[0];

    if ((osTaskState[osCurTask] & OS_TASK_FIRST_START) != 0u) {
        os_launch_new_task(osCurTask);
    }

    /* Resume incoming task context */
    osCurSP = osTaskSP[osCurTask];
    cpu_set_sp(osCurSP);
    REG_PPAGE = osTaskPPage[osCurTask];
    osOrtiServiceId = osOrtiPendingServiceId;

    REG_RPAGE = saved_rpage;
    REG_GPAGE = saved_gpage;
    REG_EPAGE = saved_epage;
    cpu_rti();
}

/**
 * @brief OSEK StartOS() entry point (ORTI trace 0x03 / 0x02). Initializes
 *        interrupt priorities, kernel control structures, fills Task 1's
 *        770-byte stack with 0x55 sentinel bytes, activates autostart tasks
 *        and alarms, starts the ECT tick timer, dispatches Task 1 via SWI,
 *        and enters the permanent Task 0 idle loop (calling D6:92BE).
 *
 * Original symbol: FUN_7fd721 @ 0x7FD721 [FF:D721]
 * Calling convention: B = app_mode; called from app_main_D6_93A6, never returns.
 */
void StartOS(uint8_t app_mode)
{
    osOrtiServiceId        = ORTI_START_OS_ENTER;
    cpu_set_ccrh(2u);
    osOrtiPendingServiceId = ORTI_START_OS_EXIT;
    osLastError            = E_OK;

    osInitInterruptPriorities();

    /* Initialize core scheduler state */
    osAppMode              = app_mode;
    osCurTask              = 0u;
    osIsrNesting           = 0u;
    osOrtiInIsr            = 0u;
    osSharedStackIdx       = 0u;
    osSharedStackOwners[0] = 0u;
    osSharedStackOwners[1] = 0u;
    osReserved6E1F         = 0u;
    osReserved6E20         = 0u;

    for (uint8_t t = 0u; t < OS_NUM_TASKS; t++) {
        osReadyNext[t]  = 0u;
        osTaskState[t]  = 0u;
        osTaskPPage[t]  = 0u;
        osTaskPrio[t]   = osTaskInitPrio[t];
        osTaskTopRes[t] = OS_INVALID_ID;
    }

    for (uint8_t c = 0u; c < OS_NUM_COUNTERS; c++) {
        osCounterAlarmHead[c] = OS_INVALID_ID;
        osCounterValue[c]     = 0u;
    }

    for (uint8_t a = 0u; a < OS_NUM_ALARMS; a++) {
        osAlarmNext[a] = a; /* Inactive sentinel: next[a] == a */
    }

    for (uint8_t r = 0u; r < OS_NUM_RESOURCES; r++) {
        osResPrevRes[r] = r;
    }

    /* Paint Task 1 private stack (0x6E41..0x7142, 770 B) with 0x55 watermark */
    far_memset_FD_821A((void *)(uintptr_t)OS_TASK1_STACK_BOT, 0x55u, OS_TASK1_STACK_LEN);

    /* Activate autostart tasks (Task 1 has OS_FLAG_AUTOSTART = 0x08) */
    for (uint8_t t = 1u; t < OS_NUM_TASKS; t++) {
        if ((osTaskFlags[t] & OS_FLAG_AUTOSTART) != 0u) {
            osTaskState[t] |= (uint8_t)(OS_TASK_ACTIVE | OS_TASK_FIRST_START);
            if (t <= 1u) {
                osSetEventArr[t - 1u] = 0u;
            }
            (void)osReadyQueueInsert(t);
        }
    }

    osStartTickTimer();
    osInitAutoStartAlarms();

    /* Dispatch initial autostart task if ready */
    if (osReadyNext[0] != 0u) {
        cpu_swi();
    }

    /* Enable all interrupts and enter permanent Task 0 Idle Loop (0x7FD7F2) */
    cpu_cli();
    cpu_set_ccrh(0u);
    for (;;) {
        osOrtiServiceId = ORTI_IDLE_LOOP_ENTER;
        app_idle_hook_D6_92BE(); /* Increments idle counter at 0x451E */
        osOrtiServiceId = ORTI_IDLE_LOOP_EXIT;
    }
}

/**
 * @brief OSEK TerminateTask() service (ORTI trace 0x13 / 0x12). Unlinks the
 *        calling task, releases its shared stack slot if it is a basic task
 *        (task >= 2), and triggers SWI to resume the next ready task.
 *
 * Address: 0x7FD802 [FF:D802] (recovered from undisassembled bytes; Ghidra
 *          mistakenly decoded byte 0x3E at 0x7FD806 as standalone WAI)
 */
uint8_t TerminateTask(void)
{
    osOrtiServiceId        = ORTI_TERMINATE_TASK_ENTER;
    osOrtiPendingServiceId = ORTI_TERMINATE_TASK_EXIT;

    cpu_set_ccrh(2u);

    uint8_t task = osCurTask;
    osTaskState[task] = 0u;
    osReadyNext[0]    = osReadyNext[task];

    if (task >= 2u) {
        osSharedStackIdx--;
    }

    cpu_swi();
    return E_OK;
}
